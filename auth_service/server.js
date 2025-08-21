// auth-service/server.js
const express = require('express');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3002; // Changed to 3002 to avoid conflict

// Middleware
app.use(cors());
app.use(express.json());

// Rate limiting for security
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100 // limit each IP to 100 requests per windowMs
});
app.use(limiter);

// PostgreSQL connection - using different database to avoid conflict
const pool = new Pool({
  user: process.env.DB_USER || 'postgres',
  host: process.env.DB_HOST || 'localhost',
  database: process.env.DB_NAME || 'auth_passwords', // Different database name
  password: process.env.DB_PASSWORD || 'password',
  port: process.env.DB_PORT || 5432,
});

// Initialize database table
async function initializeDatabase() {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS user_credentials (
        id SERIAL PRIMARY KEY,
        username VARCHAR(255) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_verified TIMESTAMP,
        failed_attempts INTEGER DEFAULT 0,
        locked_until TIMESTAMP NULL
      )
    `);
    
    // Create indexes for better performance
    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_username ON user_credentials(username);
      CREATE INDEX IF NOT EXISTS idx_locked_until ON user_credentials(locked_until);
    `);
    
    console.log('✅ Auth database initialized successfully');
  } catch (error) {
    console.error('❌ Error initializing database:', error);
    process.exit(1);
  }
}

// Helper function to hash password
async function hashPassword(password) {
  const saltRounds = 12;
  return await bcrypt.hash(password, saltRounds);
}

// Helper function to verify password
async function verifyPassword(password, hash) {
  return await bcrypt.compare(password, hash);
}

// Helper function to check if account is locked
function isAccountLocked(user) {
  if (!user.locked_until) return false;
  return new Date() < new Date(user.locked_until);
}

// Helper function to lock account after failed attempts
async function handleFailedAttempt(username) {
  const result = await pool.query(
    'SELECT failed_attempts FROM user_credentials WHERE username = $1',
    [username]
  );
  
  if (result.rows.length === 0) return;
  
  const failedAttempts = result.rows[0].failed_attempts + 1;
  let lockedUntil = null;
  
  // Lock account after 5 failed attempts for 15 minutes
  if (failedAttempts >= 5) {
    lockedUntil = new Date(Date.now() + 15 * 60 * 1000); // 15 minutes
  }
  
  await pool.query(
    'UPDATE user_credentials SET failed_attempts = $1, locked_until = $2 WHERE username = $3',
    [failedAttempts, lockedUntil, username]
  );
}

// Helper function to reset failed attempts on successful login
async function resetFailedAttempts(username) {
  await pool.query(
    'UPDATE user_credentials SET failed_attempts = 0, locked_until = NULL, last_verified = CURRENT_TIMESTAMP WHERE username = $1',
    [username]
  );
}

// Routes

// Health check
app.get('/health', (req, res) => {
  res.json({ 
    status: 'OK', 
    service: 'Auth Service (Password Manager)', 
    port: PORT,
    timestamp: new Date().toISOString() 
  });
});

// Service info
app.get('/info', (req, res) => {
  res.json({
    service: 'Authentication Service',
    version: '1.0.0',
    description: 'Password verification service for microservices architecture',
    endpoints: {
      'POST /register': 'Register new user credentials',
      'POST /verify': 'Verify user credentials',
      'GET /users/:username/exists': 'Check if user exists',
      'PUT /users/:username/password': 'Update password',
      'DELETE /users/:username': 'Delete user credentials',
      'GET /health': 'Health check',
      'GET /info': 'Service information'
    }
  });
});

// Register new user credentials
app.post('/register', async (req, res) => {
  try {
    const { username, password } = req.body;

    // Validation
    if (!username || !password) {
      return res.status(400).json({ 
        success: false, 
        message: 'Username and password are required' 
      });
    }

    if (username.length < 3 || username.length > 50) {
      return res.status(400).json({ 
        success: false, 
        message: 'Username must be between 3 and 50 characters' 
      });
    }

    if (password.length < 6) {
      return res.status(400).json({ 
        success: false, 
        message: 'Password must be at least 6 characters long' 
      });
    }

    // Check if username already exists
    const existingUser = await pool.query(
      'SELECT username FROM user_credentials WHERE username = $1',
      [username]
    );

    if (existingUser.rows.length > 0) {
      return res.status(409).json({ 
        success: false, 
        message: 'Username already exists' 
      });
    }

    // Hash password and save
    const passwordHash = await hashPassword(password);
    
    await pool.query(
      'INSERT INTO user_credentials (username, password_hash) VALUES ($1, $2)',
      [username, passwordHash]
    );

    console.log(`📝 New user registered: ${username}`);
    
    res.status(201).json({ 
      success: true, 
      message: 'User credentials registered successfully',
      username: username
    });

  } catch (error) {
    console.error('❌ Registration error:', error);
    res.status(500).json({ 
      success: false, 
      message: 'Internal server error' 
    });
  }
});

// Verify user credentials (main authentication endpoint)
app.post('/verify', async (req, res) => {
  try {
    const { username, password } = req.body;

    // Validation
    if (!username || !password) {
      return res.status(400).json({ 
        success: false, 
        message: 'Username and password are required' 
      });
    }

    // Get user from database
    const result = await pool.query(
      'SELECT username, password_hash, failed_attempts, locked_until FROM user_credentials WHERE username = $1',
      [username]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ 
        success: false, 
        message: 'Invalid credentials' 
      });
    }

    const user = result.rows[0];
    
    // Check if account is locked
    if (isAccountLocked(user)) {
      return res.status(423).json({ 
        success: false, 
        message: 'Account temporarily locked due to failed attempts. Try again later.' 
      });
    }

    // Verify password
    const isValidPassword = await verifyPassword(password, user.password_hash);

    if (!isValidPassword) {
      await handleFailedAttempt(username);
      return res.status(401).json({ 
        success: false, 
        message: 'Invalid credentials' 
      });
    }

    // Success - reset failed attempts and update last verified
    await resetFailedAttempts(username);
    
    console.log(`✅ Successful verification: ${username}`);

    res.json({ 
      success: true, 
      message: 'Credentials verified successfully',
      username: user.username,
      verified_at: new Date().toISOString()
    });

  } catch (error) {
    console.error('❌ Verification error:', error);
    res.status(500).json({ 
      success: false, 
      message: 'Internal server error' 
    });
  }
});

// Check if user exists (for your main service)
app.get('/users/:username/exists', async (req, res) => {
  try {
    const { username } = req.params;

    const result = await pool.query(
      'SELECT username, created_at, last_verified FROM user_credentials WHERE username = $1',
      [username]
    );

    res.json({ 
      exists: result.rows.length > 0,
      username: username,
      ...(result.rows.length > 0 && {
        created_at: result.rows[0].created_at,
        last_verified: result.rows[0].last_verified
      })
    });

  } catch (error) {
    console.error('❌ User check error:', error);
    res.status(500).json({ 
      success: false, 
      message: 'Internal server error' 
    });
  }
});

// Update password
app.put('/users/:username/password', async (req, res) => {
  try {
    const { username } = req.params;
    const { currentPassword, newPassword } = req.body;

    // Validation
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ 
        success: false, 
        message: 'Current password and new password are required' 
      });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ 
        success: false, 
        message: 'New password must be at least 6 characters long' 
      });
    }

    // Get current user
    const result = await pool.query(
      'SELECT password_hash, locked_until FROM user_credentials WHERE username = $1',
      [username]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ 
        success: false, 
        message: 'User not found' 
      });
    }

    const user = result.rows[0];

    // Check if account is locked
    if (isAccountLocked(user)) {
      return res.status(423).json({ 
        success: false, 
        message: 'Account temporarily locked. Try again later.' 
      });
    }

    // Verify current password
    const isValidPassword = await verifyPassword(currentPassword, user.password_hash);
    
    if (!isValidPassword) {
      await handleFailedAttempt(username);
      return res.status(401).json({ 
        success: false, 
        message: 'Current password is incorrect' 
      });
    }

    // Hash new password and update
    const newPasswordHash = await hashPassword(newPassword);
    
    await pool.query(
      'UPDATE user_credentials SET password_hash = $1, updated_at = CURRENT_TIMESTAMP, failed_attempts = 0, locked_until = NULL WHERE username = $2',
      [newPasswordHash, username]
    );

    console.log(`🔄 Password updated: ${username}`);

    res.json({ 
      success: true, 
      message: 'Password updated successfully' 
    });

  } catch (error) {
    console.error('❌ Password update error:', error);
    res.status(500).json({ 
      success: false, 
      message: 'Internal server error' 
    });
  }
});

// Delete user credentials
app.delete('/users/:username', async (req, res) => {
  try {
    const { username } = req.params;
    const { password } = req.body;

    // Validation
    if (!password) {
      return res.status(400).json({ 
        success: false, 
        message: 'Password confirmation is required' 
      });
    }

    // Get user and verify password
    const result = await pool.query(
      'SELECT password_hash FROM user_credentials WHERE username = $1',
      [username]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ 
        success: false, 
        message: 'User not found' 
      });
    }

    const isValidPassword = await verifyPassword(password, result.rows[0].password_hash);
    
    if (!isValidPassword) {
      return res.status(401).json({ 
        success: false, 
        message: 'Password confirmation failed' 
      });
    }

    // Delete user
    await pool.query(
      'DELETE FROM user_credentials WHERE username = $1',
      [username]
    );

    console.log(`🗑️ User deleted: ${username}`);

    res.json({ 
      success: true, 
      message: 'User credentials deleted successfully' 
    });

  } catch (error) {
    console.error('❌ Delete user error:', error);
    res.status(500).json({ 
      success: false, 
      message: 'Internal server error' 
    });
  }
});

// Get user statistics (optional admin endpoint)
app.get('/admin/stats', async (req, res) => {
  try {
    const stats = await pool.query(`
      SELECT 
        COUNT(*) as total_users,
        COUNT(*) FILTER (WHERE locked_until > NOW()) as locked_users,
        COUNT(*) FILTER (WHERE last_verified > NOW() - INTERVAL '24 hours') as active_today,
        COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '7 days') as new_this_week
      FROM user_credentials
    `);

    res.json({
      success: true,
      stats: stats.rows[0]
    });

  } catch (error) {
    console.error('❌ Stats error:', error);
    res.status(500).json({ 
      success: false, 
      message: 'Internal server error' 
    });
  }
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error('❌ Unhandled error:', err);
  res.status(500).json({ 
    success: false, 
    message: 'Internal server error' 
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ 
    success: false, 
    message: 'Endpoint not found' 
  });
});

// Start server
async function startServer() {
  try {
    await initializeDatabase();
    
    app.listen(PORT, () => {
      console.log(`🚀 Auth Service running on port ${PORT}`);
      console.log(`📋 Service info: http://localhost:${PORT}/info`);
      console.log(`🏥 Health check: http://localhost:${PORT}/health`);
      console.log(`🔐 Ready to handle authentication requests`);
    });
  } catch (error) {
    console.error('❌ Failed to start server:', error);
    process.exit(1);
  }
}

// Graceful shutdown
process.on('SIGTERM', async () => {
  console.log('🛑 Received SIGTERM, shutting down gracefully');
  await pool.end();
  process.exit(0);
});

process.on('SIGINT', async () => {
  console.log('🛑 Received SIGINT, shutting down gracefully');
  await pool.end();
  process.exit(0);
});

startServer();