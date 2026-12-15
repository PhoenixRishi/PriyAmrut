import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createClient } from '@supabase/supabase-js';
import { Cashfree } from 'cashfree-pg';
import rateLimit from 'express-rate-limit';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.set('trust proxy', 1);
const port = Number(process.env.PORT || 3000);
const required = [
  'SUPABASE_URL',
  'SUPABASE_SERVICE_ROLE_KEY',
  'CASHFREE_APP_ID',
  'CASHFREE_SECRET_KEY'
];
const missing = required.filter(k => !process.env[k]);
const supabase = process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY
  ? createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession:false } }) : null;
const cashfree = process.env.CASHFREE_APP_ID && process.env.CASHFREE_SECRET_KEY
  ? new Cashfree(
      Cashfree.SANDBOX,
      process.env.CASHFREE_APP_ID,
      process.env.CASHFREE_SECRET_KEY
    )
  : null;
  const supabaseAuth = process.env.SUPABASE_URL && process.env.SUPABASE_ANON_KEY
  ? createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false
      }
    })
  : null;
// Verify that the request belongs to the authorised organiser
async function requireAdmin(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7)
      : '';

    if (!token) {
      return res.status(401).json({ error: 'Please sign in first.' });
    }

    const { data, error } = await supabase.auth.getUser(token);

    if (error || !data.user) {
      return res.status(401).json({ error: 'Invalid or expired session.' });
    }

    if (
      data.user.id !== process.env.ADMIN_USER_ID ||
      data.user.email !== process.env.ADMIN_EMAIL
    ) {
      return res.status(403).json({ error: 'You are not authorised.' });
    }

    req.adminUser = data.user;
    next();
  } catch (error) {
    console.error('Admin authentication error:', error);
    return res.status(500).json({ error: 'Authentication failed.' });
  }
}


app.post(
  '/api/payments/webhook',
  express.raw({ type: 'application/json' }),
  async (req, res) => {
    console.log('🔥 CASHFREE WEBHOOK REQUEST RECEIVED');
    try {
      if (!cashfree || !supabase) {
        return res.status(503).send('Payment service not configured');
      }

      if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
        return res.status(400).send('Missing or invalid webhook body');
      }

      const signature = req.get('x-webhook-signature');
      const timestamp = req.get('x-webhook-timestamp');

      if (!signature || !timestamp) {
        return res.status(400).send('Missing webhook signature');
      }

      const rawBody = req.body.toString('utf8');

      let event;

      try {
        const verified = cashfree.PGVerifyWebhookSignature(
          signature,
          rawBody,
          timestamp
        );

        event = verified.object;
      } catch (error) {
        console.error('Cashfree signature verification failed:', error.message);
        return res.status(400).send('Invalid webhook signature');
      }

      if (!event || !event.type) {
        return res.status(400).send('Invalid webhook event');
      }

      const eventType = event.type;
      const data = event.data || {};

      const orderId = data.order?.order_id;
      const paymentId = data.payment?.cf_payment_id?.toString();
      const paymentStatus = data.payment?.payment_status;

      const eventId = [
        eventType,
        orderId,
        paymentId,
        paymentStatus
      ].filter(Boolean).join('_');

      // Process successful payments before recording the event.
      // This allows Cashfree retries if the database update fails.
      if (eventType === 'PAYMENT_SUCCESS_WEBHOOK') {
        if (!orderId || !paymentId || paymentStatus !== 'SUCCESS') {
          return res.status(400).send('Incomplete payment success event');
        }

        const { data: updated, error } = await supabase
          .from('contributions')
          .update({
            status: 'paid',
            provider_payment_id: paymentId,
            paid_at: new Date().toISOString()
          })
          .eq('provider_order_id', orderId)
          .select('provider_order_id');

        if (error) {
          console.error('Payment update error:', error);
          return res.status(500).send('Could not update payment');
        }

        if (!updated || updated.length === 0) {
          console.error('No contribution found for order:', orderId);
          return res.status(500).send('Contribution not found');
        }
      }

      // Failed payments must never overwrite an already paid contribution.
      if (eventType === 'PAYMENT_FAILED_WEBHOOK') {
        if (!orderId) {
          return res.status(400).send('Missing order ID');
        }

        const { error } = await supabase
          .from('contributions')
          .update({ status: 'failed' })
          .eq('provider_order_id', orderId)
          .neq('status', 'paid');

        if (error) {
          console.error('Failed payment update error:', error);
          return res.status(500).send('Could not update failed payment');
        }
      }

      // Record the event only after payment processing succeeds.
      if (eventId) {
        const { error } = await supabase
          .from('payment_events')
          .insert({
            provider_event_id: `cashfree_${eventId}`,
            event_type: eventType,
            payload: event
          });

        if (error && error.code !== '23505') {
          console.error('Payment event storage error:', error);
          return res.status(500).send('Could not record payment event');
        }

        if (error?.code === '23505') {
          return res.json({ received: true, duplicate: true });
        }
      }

      return res.json({ received: true });

    } catch (error) {
      console.error('Cashfree webhook processing error:', error);
      return res.status(500).send('Webhook processing failed');
    }
  }
);

app.use(express.json({
  limit: '30kb',
  verify: (req, res, buf) => {
    req.rawBody = buf.toString('utf8');
  }
}));
// Admin login
app.post('/api/admin/login', async (req, res) => {
  try {
    if (!supabaseAuth) {
      return res.status(503).json({ error: 'Authentication is not configured.' });
    }

    const { email, password } = req.body;

    if (
      !email ||
      email.trim().toLowerCase() !== process.env.ADMIN_EMAIL?.toLowerCase()
    ) {
      return res.status(403).json({ error: 'Unauthorised account.' });
    }

    if (!password) {
      return res.status(400).json({ error: 'Password is required.' });
    }

    const { data, error } = await supabaseAuth.auth.signInWithPassword({
      email: email.trim(),
      password
    });

    if (error || !data.session || data.user.id !== process.env.ADMIN_USER_ID) {
      return res.status(401).json({ error: 'Invalid login details.' });
    }

    res.json({
      access_token: data.session.access_token,
      expires_in: data.session.expires_in,
      user: {
        id: data.user.id,
        email: data.user.email
      }
    });
  } catch (error) {
    console.error('Admin login error:', error);
    res.status(500).json({ error: 'Login failed.' });
  }
});
app.use(express.static(path.join(__dirname,'public')));
app.get('/payment-return', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'payment-return.html'));
});
app.use('/api', rateLimit({windowMs:60_000,limit:60,standardHeaders:true,legacyHeaders:false}));
const ready = (req,res,next) => { if (!supabase) return res.status(503).json({error:'Database is not configured yet'}); next(); };
const clean = s => String(s ?? '').trim();

// Public payload deliberately excludes amounts, targets, dream association and transaction IDs.

app.get('/api/public/summary', ready, async (_req, res) => {
  try {
    const [
      { data: dreams, error: dreamsError },
      { data: payments, error: paymentsError }
    ] = await Promise.all([
      supabase
        .from('dreams')
        .select('id, title, target_paise')
        .eq('active', true),

      supabase
        .from('contributions')
        .select('dream_id, amount_paise, contributor_id')
        .eq('status', 'paid')
    ]);

    if (dreamsError || paymentsError) {
      console.error('Public summary error:', dreamsError, paymentsError);
      return res.status(500).json({ error: 'Could not load progress.' });
    }

    // Calculate dream progress percentages
    const sums = Object.fromEntries(
      dreams.map(dream => [dream.id, 0])
    );

    for (const payment of payments) {
      sums[payment.dream_id] =
        (sums[payment.dream_id] || 0) + Number(payment.amount_paise);
    }

    const goals = Object.fromEntries(
      dreams.map(dream => [
        dream.id,
        dream.target_paise
          ? Math.min(
              100,
              Math.round(
                sums[dream.id] / Number(dream.target_paise) * 100
              )
            )
          : 0
      ])
    );

    // Calculate overall progress
    const targetTotal = dreams.reduce(
      (total, dream) => total + Number(dream.target_paise),
      0
    );

    const paidTotal = Object.values(sums).reduce(
      (total, amount) => total + amount,
      0
    );

    const overall = targetTotal
      ? Math.min(100, Math.round(paidTotal / targetTotal * 100))
      : 0;

    // Collect unique supporter IDs
    const contributorIds = [
      ...new Set(
        payments
          .map(payment => payment.contributor_id)
          .filter(Boolean)
      )
    ];

    let supporters = [];

    if (contributorIds.length > 0) {
      const { data: contributorRecords, error: contributorsError } =
        await supabase
          .from('contributors')
          .select('id, display_name')
          .in('id', contributorIds);

      if (contributorsError) {
        console.error('Supporters query error:', contributorsError);
        return res.status(500).json({
          error: 'Could not load supporters.'
        });
      }

      const supporterMap = new Map();

      for (const contributor of contributorRecords) {
        supporterMap.set(contributor.id, {
  name: contributor.display_name,
  dreams_supported: []
});
      }

      // Group supported dreams under each unique supporter
      for (const payment of payments) {
        const supporter = supporterMap.get(payment.contributor_id);
        const dream = dreams.find(d => d.id === payment.dream_id);

        if (supporter && dream &&
            !supporter.dreams_supported.includes(dream.title)) {
          supporter.dreams_supported.push(dream.title);
        }
      }

      supporters = [...supporterMap.values()];
    }

    // Return public-safe information only
    res.json({
      goals,
      overall,
      contributors: supporters.length,
      supporters
    });

  } catch (error) {
    console.error('Public summary error:', error);
    res.status(500).json({
      error: 'Could not load public summary.'
    });
  }
});

app.get('/api/public/letters', ready, async (_req, res) => {
  const { data, error } = await supabase
    .from('letters')
    .select('id, name, message, show_name, created_at')
    .eq('status', 'approved')
    .order('created_at', { ascending: false })
    .limit(80);

  if (error) {
    console.error('Public letters error:', error);
    return res.status(500).json({ error: 'Could not load letters' });
  }

  const publicLetters = data.map(letter => ({
    id: letter.id,
    name: letter.show_name ? letter.name : null,
    message: letter.message,
    created_at: letter.created_at
  }));

  res.json({ letters: publicLetters });
});
app.post('/api/public/letters', rateLimit({windowMs:60*60*1000,limit:5}), ready, async (req,res) => {
  const name=clean(req.body?.name).slice(0,60), message=clean(req.body?.message);
  if(message.length<1||message.length>700||req.body?.consent!==true) return res.status(400).json({error:'A message and public-display consent are required'});
  
const { error } = await supabase.from('letters').insert({
  name: name || null,
  message,
  consent: true,
  show_name: Boolean(name),
  status: 'pending'
});

if(error) {
  console.error('Letter submission error:', error);
  return res.status(500).json({error:'Could not save your letter'});
}

  res.status(201).json({message:'Thank you. Your letter has been submitted for approval.'});
});


app.post('/api/payments/order', rateLimit({ windowMs: 60_000, limit: 8 }), ready, async (req, res) => {
  try {
    if (!cashfree) {
      return res.status(503).json({ error: 'Payment gateway is not configured' });
    }

    const dream = clean(req.body?.dream);
    const name = clean(req.body?.name).slice(0, 60);
    const phone = clean(req.body?.phone);
    const amount = Number(req.body?.amount);

    if (!['honeymoon', 'home', 'car'].includes(dream)) {
      return res.status(400).json({ error: 'Choose a valid dream' });
    }

    if (
  !name ||
  !/^[6-9]\d{9}$/.test(phone) ||
  !Number.isSafeInteger(amount) ||
  amount < 100 ||
  amount > 1000000)
 {
      return res.status(400).json({
        error: 'Enter your name, a valid 10-digit mobile number, and an amount between ₹100 and ₹10,00,000'
      });
    }

    const { data: d, error: dreamError } = await supabase
      .from('dreams')
      .select('id')
      .eq('id', dream)
      .eq('active', true)
      .single();

    if (dreamError || !d) {
      return res.status(400).json({ error: 'This dream is currently unavailable' });
    }

    const nameKey = name.toLocaleLowerCase('en-IN').replace(/\s+/g, ' ').trim();

    const { data: contributor, error: contributorError } = await supabase
      .from('contributors')
      .upsert({
        display_name: name,
name_key: nameKey,
phone,
show_name: true
      }, { onConflict: 'name_key' })
      .select('id')
      .single();

    if (contributorError) {
      console.error('Contributor creation error:', contributorError);
      return res.status(500).json({ error: 'Could not save supporter details' });
    }

    const orderId = `priyamrut_${crypto.randomUUID().replaceAll('-', '')}`;

    const orderRequest = {
      order_id: orderId,
      order_amount: amount,
      order_currency: 'INR',
      customer_details: {
        customer_id: contributor.id,
        customer_name: name,
        customer_phone: phone
      },
      order_meta: {
  return_url: `${process.env.APP_BASE_URL}/payment-return?order_id={order_id}`,
  notify_url: process.env.CASHFREE_NOTIFY_URL
}
      };
      console.log('Webhook URL being sent:', orderRequest.order_meta.notify_url);
      const cashfreeResponse = await cashfree.PGCreateOrder(orderRequest);

      const order = cashfreeResponse.data;
      console.log('Cashfree returned order_meta:', order.order_meta);

      const { error: contributionError } = await supabase
        .from('contributions')
        .insert({
          provider_order_id: order.order_id,
          dream_id: dream,
          contributor_id: contributor.id,
          contributor_name: name,
          amount_paise: amount * 100,
          status: 'created'
        });

      if (contributionError) {
        console.error('Contribution creation error:', contributionError);
        return res.status(500).json({ error: 'Could not save payment order' });
      }

      res.status(201).json({
        orderId: order.order_id,
        paymentSessionId: order.payment_session_id,
        amount: amount * 100,
        currency: 'INR',
        name: 'Amrut & Priyanka'
      });

    } catch (error) {
      console.error('Cashfree order creation error:', error.response?.data || error.message);
      res.status(500).json({ error: 'Could not create payment order' });
    }
  });


app.get('/api/payments/status', ready, async (req, res) => {
  try {
    const orderId = String(req.query.order_id || '').trim();

    if (!orderId || !/^priyamrut_[a-f0-9]+$/i.test(orderId)) {
      return res.status(400).json({ error: 'Invalid order ID' });
    }

    const { data: contribution, error } = await supabase
      .from('contributions')
      .select('provider_order_id, status')
      .eq('provider_order_id', orderId)
      .maybeSingle();

    if (error) throw error;

    if (!contribution) {
      return res.status(404).json({ error: 'Order not found' });
    }

    const response = await cashfree.PGFetchOrder(orderId);
    const cashfreeStatus = response.data.order_status;

if (cashfreeStatus === 'PAID') {
  const { error: updateError } = await supabase
    .from('contributions')
    .update({
      status: 'paid',
      paid_at: new Date().toISOString()
    })
    .eq('provider_order_id', orderId);

  if (updateError) throw updateError;

  return res.json({ status: 'paid' });
}

    if (cashfreeStatus === 'EXPIRED' || cashfreeStatus === 'TERMINATED') {
      return res.json({ status: 'failed' });
    }

    return res.json({ status: 'pending' });

  } catch (error) {
    console.error('Payment status check error:', error.response?.data || error.message);
    return res.status(500).json({ error: 'Could not check payment status' });
  }
});


// Client-side checkout success is verified cryptographically, but webhook remains the source of truth.
app.post('/api/payments/verify', ready, async (req,res) => {
  const {orderId,paymentId,signature}=req.body||{};
  if(!orderId||!paymentId||!signature) return res.status(400).json({error:'Missing payment verification fields'});
  const expected=crypto.createHmac('sha256',process.env.RAZORPAY_KEY_SECRET).update(`${orderId}|${paymentId}`).digest('hex');
  const a=Buffer.from(String(signature)),b=Buffer.from(expected);
  if(a.length!==b.length||!crypto.timingSafeEqual(a,b)) return res.status(400).json({error:'Payment signature verification failed'});
  const payment=await razorpay.payments.fetch(paymentId);
  if(payment.order_id!==orderId||payment.status!=='captured') return res.status(409).json({error:'Payment is not captured yet'});
  const {error}=await supabase.from('contributions').update({status:'paid',provider_payment_id:paymentId,paid_at:new Date().toISOString()}).eq('provider_order_id',orderId).neq('status','paid');
  if(error) return res.status(500).json({error:'Could not record verified payment'});
  res.json({verified:true});
});// Check admin authentication
app.get('/api/admin/check', requireAdmin, (req, res) => {
  res.json({
    authenticated: true,
    email: req.adminUser.email
  });
});

// Admin: view all submitted letters
app.get('/api/admin/letters', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('letters')
      .select('id, name, message, consent, status, created_at')
      .order('created_at', { ascending: false });

    if (error) throw error;

    res.json({ letters: data });
  } catch (error) {
    console.error('Admin letters error:', error);
    res.status(500).json({ error: 'Could not load letters.' });
  }
});
// Admin: view dream targets
app.get('/api/admin/dreams', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('dreams')
      .select('id, title, target_paise, active')
      .order('id');

    if (error) throw error;

    res.json({ dreams: data });
  } catch (error) {
    console.error('Admin dreams error:', error);
    res.status(500).json({ error: 'Could not load dream targets.' });
  }
});
// Admin: financial overview
app.get('/api/admin/overview', requireAdmin, async (req, res) => {
  try {
    const { data: contributions, error } = await supabase
      .from('contributions')
      .select('dream_id, amount_paise, status');

    if (error) throw error;

    const paid = contributions.filter(c => c.status === 'paid');
    const pending = contributions.filter(c => c.status === 'created');
    const refunded = contributions.filter(c => c.status === 'refunded');
    const failed = contributions.filter(c => c.status === 'failed');

    const totalCollectedPaise = paid.reduce(
      (sum, c) => sum + Number(c.amount_paise), 0
    );

    const dreamCollections = {
      honeymoon: 0,
      home: 0,
      car: 0
    };

    paid.forEach(c => {
      if (Object.hasOwn(dreamCollections, c.dream_id)) {
        dreamCollections[c.dream_id] += Number(c.amount_paise);
      }
    });

    res.json({
      total_collected_paise: totalCollectedPaise,
      successful_count: paid.length,
      pending_count: pending.length,
      failed_count: failed.length,
      refunded_count: refunded.length,
      refunded_total_paise: refunded.reduce(
        (sum, c) => sum + Number(c.amount_paise), 0
      ),
      dreams: dreamCollections
    });

  } catch (error) {
    console.error('Admin overview error:', error);
    res.status(500).json({ error: 'Could not load financial overview.' });
  }
});

// Admin: fetch recent transactions
app.get('/api/admin/contributions', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('contributions')
      .select(`
        id,
        provider_order_id,
        provider_payment_id,
        dream_id,
        contributor_name,
        amount_paise,
        status,
        created_at,
        paid_at,
        refunded_at
      `)
      .order('created_at', { ascending: false })
      .limit(100);

    if (error) throw error;

    res.json({ contributions: data });

  } catch (error) {
    console.error('Admin contributions error:', error);
    res.status(500).json({
      error: 'Could not load transactions.'
    });
  }
});

// Admin: fetch supporter records
app.get('/api/admin/supporters', requireAdmin, async (req, res) => {
  try {
    const { data: supporters, error: supportersError } = await supabase
      .from('contributors')
      .select('id, display_name, created_at')
      .order('created_at', { ascending: false });

    if (supportersError) throw supportersError;

    const { data: contributions, error: contributionsError } = await supabase
      .from('contributions')
      .select('contributor_id, dream_id, status');

    if (contributionsError) throw contributionsError;

    const supporterRecords = supporters.map(s => {
      const paidDreams = contributions
        .filter(c => c.contributor_id === s.id && c.status === 'paid')
        .map(c => c.dream_id);

      return {
        id: s.id,
        display_name: s.display_name,
        created_at: s.created_at,
        dreams_supported: [...new Set(paidDreams)]
      };
    });

    res.json({ supporters: supporterRecords });

  } catch (error) {
    console.error('Admin supporters error:', error);
    res.status(500).json({
      error: 'Could not load supporter records.'
    });
  }
});


// Admin: update a dream target
app.patch('/api/admin/dreams/:id', requireAdmin, async (req, res) => {
  try {
 const { target_rupees } = req.body;

if (!Number.isSafeInteger(target_rupees) || target_rupees <= 0) {
  return res.status(400).json({
    error: 'Target must be a positive whole number in rupees.'
  });
}

const target_paise = target_rupees * 100;

if (!Number.isSafeInteger(target_paise)) {
  return res.status(400).json({ error: 'Target amount is too large.' });
}

    const { data, error } = await supabase
      .from('dreams')
      .update({ target_paise })
      .eq('id', req.params.id)
      .select('id, title, target_paise')
      .single();

    if (error) throw error;

    res.json({ success: true, dream: data });
  } catch (error) {
    console.error('Dream target update error:', error);
    res.status(500).json({ error: 'Could not update dream target.' });
  }
});

// Admin: approve a letter
app.patch('/api/admin/letters/:id/approve', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('letters')
      .update({ status: 'approved' })
      .eq('id', req.params.id)
      .select('id, status')
      .single();

    if (error) throw error;

    res.json({ success: true, letter: data });
  } catch (error) {
    console.error('Letter approval error:', error);
    res.status(500).json({ error: 'Could not approve letter.' });
  }
});
// Admin: hide a letter
app.patch('/api/admin/letters/:id/hide', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('letters')
      .update({ status: 'hidden' })
      .eq('id', req.params.id)
      .select('id, status')
      .single();

    if (error) throw error;

    res.json({ success: true, letter: data });
  } catch (error) {
    console.error('Letter hiding error:', error);
    res.status(500).json({ error: 'Could not hide letter.' });
  }
});
// Admin: permanently delete a letter
app.delete('/api/admin/letters/:id', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('letters')
      .delete()
      .eq('id', req.params.id)
      .select('id')
      .single();

    if (error) throw error;

    res.json({ success: true, deletedId: data.id });
  } catch (error) {
    console.error('Letter deletion error:', error);
    res.status(500).json({ error: 'Could not delete letter.' });
  }
});
// Health check
app.get('/api/health', (req, res) =>
  res.json({ ok: true, configured: missing.length === 0, missing })
);
app.listen(port, '0.0.0.0', () =>console.log(`PriyAmrut running at http://localhost:${port}`));
