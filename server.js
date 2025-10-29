const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { sql } = require('@vercel/postgres');

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors());
app.use(express.json());

// Initialize database
async function initDatabase() {
  try {
    await sql`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        email VARCHAR(255) UNIQUE NOT NULL,
        password VARCHAR(255) NOT NULL,
        name VARCHAR(255),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `;

    await sql`
      CREATE TABLE IF NOT EXISTS subscriptions (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name VARCHAR(255) NOT NULL,
        cost DECIMAL(10, 2) NOT NULL,
        billing_cycle VARCHAR(50) NOT NULL,
        category VARCHAR(100) NOT NULL,
        next_billing_date DATE NOT NULL,
        last_used DATE,
        notes TEXT,
        status VARCHAR(50) DEFAULT 'active',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `;

    await sql`
      CREATE TABLE IF NOT EXISTS user_settings (
        id SERIAL PRIMARY KEY,
        user_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        email_notifications BOOLEAN DEFAULT true,
        renewal_reminder_days INTEGER DEFAULT 7,
        unused_threshold_days INTEGER DEFAULT 90,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `;
    console.log('Database initialized');
  } catch (error) {
    console.log('Database already exists:', error.message);
  }
}

// Auth middleware
const authenticate = async (req, res, next) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      return res.status(401).json({ error: 'No token provided' });
    }
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'fallback-secret');
    req.userId = decoded.id;
    next();
  } catch (error) {
    res.status(401).json({ error: 'Invalid token' });
  }
};

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'API is running' });
});

// Auth routes
app.post('/api/auth/register', async (req, res) => {
  try {
    await initDatabase();
    const { email, password, name } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }

    const existing = await sql`SELECT id FROM users WHERE email = ${email}`;
    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'User already exists' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const result = await sql`
      INSERT INTO users (email, password, name)
      VALUES (${email}, ${hashedPassword}, ${name || null})
      RETURNING id, email, name
    `;

    const user = result.rows[0];
    await sql`INSERT INTO user_settings (user_id) VALUES (${user.id})`;

    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET || 'fallback-secret',
      { expiresIn: '7d' }
    );

    res.status(201).json({ token, user });
  } catch (error) {
    console.error('Register error:', error);
    res.status(500).json({ error: 'Registration failed' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const result = await sql`SELECT * FROM users WHERE email = ${email}`;
    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = result.rows[0];
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET || 'fallback-secret',
      { expiresIn: '7d' }
    );

    res.json({ token, user: { id: user.id, email: user.email, name: user.name } });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Login failed' });
  }
});

app.get('/api/auth/me', authenticate, async (req, res) => {
  try {
    const result = await sql`SELECT id, email, name FROM users WHERE id = ${req.userId}`;
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    res.json({ user: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get user' });
  }
});

// Subscriptions routes
app.get('/api/subscriptions', authenticate, async (req, res) => {
  try {
    const result = await sql`
      SELECT * FROM subscriptions 
      WHERE user_id = ${req.userId} 
      ORDER BY created_at DESC
    `;
    res.json({ subscriptions: result.rows });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get subscriptions' });
  }
});

app.post('/api/subscriptions', authenticate, async (req, res) => {
  try {
    const { name, cost, billing_cycle, category, next_billing_date, last_used, notes } = req.body;
    const result = await sql`
      INSERT INTO subscriptions (user_id, name, cost, billing_cycle, category, next_billing_date, last_used, notes)
      VALUES (${req.userId}, ${name}, ${cost}, ${billing_cycle}, ${category}, ${next_billing_date}, ${last_used || null}, ${notes || null})
      RETURNING *
    `;
    res.status(201).json({ subscription: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: 'Failed to create subscription' });
  }
});

app.get('/api/subscriptions/:id', authenticate, async (req, res) => {
  try {
    const result = await sql`
      SELECT * FROM subscriptions 
      WHERE id = ${req.params.id} AND user_id = ${req.userId}
    `;
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Subscription not found' });
    }
    res.json({ subscription: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get subscription' });
  }
});

app.put('/api/subscriptions/:id', authenticate, async (req, res) => {
  try {
    const { name, cost, billing_cycle, category, next_billing_date, last_used, notes, status } = req.body;
    const result = await sql`
      UPDATE subscriptions 
      SET name = ${name}, cost = ${cost}, billing_cycle = ${billing_cycle},
          category = ${category}, next_billing_date = ${next_billing_date},
          last_used = ${last_used || null}, notes = ${notes || null}, status = ${status || 'active'},
          updated_at = CURRENT_TIMESTAMP
      WHERE id = ${req.params.id} AND user_id = ${req.userId}
      RETURNING *
    `;
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Subscription not found' });
    }
    res.json({ subscription: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: 'Failed to update subscription' });
  }
});

app.delete('/api/subscriptions/:id', authenticate, async (req, res) => {
  try {
    const result = await sql`
      DELETE FROM subscriptions 
      WHERE id = ${req.params.id} AND user_id = ${req.userId}
      RETURNING *
    `;
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Subscription not found' });
    }
    res.json({ message: 'Subscription deleted' });
  } catch (error) {
    res.status(500).json({ error: 'Failed to delete subscription' });
  }
});

// Analytics routes
app.get('/api/analytics/overview', authenticate, async (req, res) => {
  try {
    const subs = await sql`SELECT * FROM subscriptions WHERE user_id = ${req.userId} AND status = 'active'`;
    const subscriptions = subs.rows;
    
    const totalMonthly = subscriptions.reduce((sum, sub) => {
      const cost = parseFloat(sub.cost);
      if (sub.billing_cycle === 'monthly') return sum + cost;
      if (sub.billing_cycle === 'yearly') return sum + (cost / 12);
      return sum;
    }, 0);

    res.json({
      totalMonthly: totalMonthly.toFixed(2),
      totalYearly: (totalMonthly * 12).toFixed(2),
      totalSubscriptions: subscriptions.length,
      activeSubscriptions: subscriptions.filter(s => s.status === 'active').length
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get overview' });
  }
});

app.get('/api/analytics/by-category', authenticate, async (req, res) => {
  try {
    const result = await sql`
      SELECT category, SUM(cost) as total, COUNT(*) as count
      FROM subscriptions 
      WHERE user_id = ${req.userId} AND status = 'active'
      GROUP BY category
    `;
    res.json({ categories: result.rows });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get categories' });
  }
});

app.get('/api/analytics/dead-weight', authenticate, async (req, res) => {
  try {
    const result = await sql`
      SELECT * FROM subscriptions 
      WHERE user_id = ${req.userId} 
      AND status = 'active'
      AND (last_used IS NULL OR last_used < NOW() - INTERVAL '90 days')
    `;
    res.json({ deadWeight: result.rows });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get dead weight' });
  }
});

app.get('/api/analytics/trends', authenticate, async (req, res) => {
  try {
    const months = parseInt(req.query.months) || 6;
    const result = await sql`
      SELECT 
        DATE_TRUNC('month', created_at) as month,
        SUM(cost) as total
      FROM subscriptions 
      WHERE user_id = ${req.userId}
      AND created_at > NOW() - INTERVAL '${months} months'
      GROUP BY month
      ORDER BY month
    `;
    res.json({ trends: result.rows });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get trends' });
  }
});

app.get('/api/analytics/recommendations', authenticate, async (req, res) => {
  try {
    const subs = await sql`SELECT * FROM subscriptions WHERE user_id = ${req.userId} AND status = 'active'`;
    const recommendations = [];
    
    subs.rows.forEach(sub => {
      if (!sub.last_used || new Date(sub.last_used) < new Date(Date.now() - 90 * 24 * 60 * 60 * 1000)) {
        recommendations.push({
          type: 'unused',
          subscription: sub,
          message: `Consider canceling ${sub.name} - unused for 90+ days`
        });
      }
    });

    res.json({ recommendations });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get recommendations' });
  }
});

// Start server
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  initDatabase();
});
