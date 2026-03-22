# Getting Started with Auth-Guard-Core

## Installation

```bash
# Copy to your project
cp -r auth-guard-core/src your-project/src/auth-guard

# Install dependencies
npm install jsonwebtoken bcryptjs redis passport speakeasy qrcode
npm install -D @types/jsonwebtoken @types/bcryptjs
```

## Basic Setup

### 1. Initialize Authenticator

```typescript
import { JWTAuthenticator } from './auth-guard';

const auth = new JWTAuthenticator({
  secret: process.env.JWT_SECRET!,
  expiresIn: '24h',
  refreshTokenExpiry: '7d'
});
```

### 2. Hash Password

```typescript
// Registration
const passwordHash = auth.hashPassword(req.body.password);
await db.users.create({
  email: req.body.email,
  passwordHash
});
```

### 3. Login Endpoint

```typescript
app.post('/auth/login', async (req, res) => {
  const user = await db.users.findByEmail(req.body.email);
  
  if (!user || !auth.comparePassword(req.body.password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  
  const token = auth.sign({
    userId: user.id,
    email: user.email,
    role: user.role
  });
  
  const refreshToken = auth.generateRefreshToken();
  await db.refreshTokens.create({
    userId: user.id,
    token: refreshToken
  });
  
  res.json({
    accessToken: token,
    refreshToken,
    expiresIn: 3600
  });
});
```

### 4. Protected Routes

```typescript
import { authMiddleware } from './auth-guard/middleware';

app.use(authMiddleware(auth));

app.get('/profile', (req, res) => {
  res.json({ user: req.user });
});
```

### 5. RBAC Setup

```typescript
import { RBACAuthorizer } from './auth-guard';

const rbac = new RBACAuthorizer();

// Define roles
rbac.createRole('admin', [
  'read:users',
  'write:users',
  'delete:users',
  'read:settings',
  'write:settings'
]);

rbac.createRole('user', [
  'read:profile',
  'write:profile'
]);

// Protect routes
app.use(permissionMiddleware(rbac, ['write:users']));

app.delete('/users/:id', (req, res) => {
  res.json({ deleted: true });
});
```

## MFA Setup

```typescript
import { MFAManager } from './auth-guard';

const mfa = new MFAManager();

// User enables MFA
app.post('/auth/mfa/enable', authMiddleware(auth), async (req, res) => {
  const secret = mfa.generateSecret(req.user.id);
  const qrCode = mfa.generateQRCode(secret);
  
  // Store secret temporarily
  await db.cache.set(`mfa:${req.user.id}`, secret, 300);
  
  res.json({ qrCode });
});

// Verify MFA setup
app.post('/auth/mfa/verify', authMiddleware(auth), async (req, res) => {
  const secret = await db.cache.get(`mfa:${req.user.id}`);
  
  if (!mfa.verify(req.body.token, secret)) {
    return res.status(401).json({ error: 'Invalid code' });
  }
  
  await db.users.update(req.user.id, {
    mfaSecret: secret,
    mfaEnabled: true
  });
  
  res.json({ success: true });
});
```

## Token Refresh

```typescript
app.post('/auth/refresh', async (req, res) => {
  const refreshToken = req.body.refreshToken;
  
  const token = await db.refreshTokens.findByToken(refreshToken);
  if (!token || token.expiresAt < new Date()) {
    return res.status(401).json({ error: 'Invalid refresh token' });
  }
  
  const user = await db.users.findById(token.userId);
  const newAccessToken = auth.sign({
    userId: user.id,
    email: user.email,
    role: user.role
  });
  
  res.json({ accessToken: newAccessToken });
});
```

## Logout

```typescript
app.post('/auth/logout', authMiddleware(auth), async (req, res) => {
  // Invalidate refresh token
  await db.refreshTokens.deleteByUserId(req.user.id);
  
  // Optional: Blacklist access token (for immediate revocation)
  // await cache.set(`blacklist:${token}`, true, 86400);
  
  res.json({ success: true });
});
```

## API Keys

```typescript
import { APIKeyManager } from './auth-guard';

const apiKeyManager = new APIKeyManager();

// Generate API key
app.post('/api-keys', authMiddleware(auth), async (req, res) => {
  const keyData = apiKeyManager.generateKey(req.user.id);
  
  // Hash before storing
  const hashedKey = apiKeyManager.hashKey(keyData.key);
  
  await db.apiKeys.create({
    userId: req.user.id,
    hashedKey,
    name: req.body.name,
    permissions: req.body.permissions
  });
  
  res.json({
    key: keyData.key,  // Only shown once
    id: keyData.id
  });
});
```

## Configuration

```typescript
// config/auth.ts
export const authConfig = {
  jwt: {
    secret: process.env.JWT_SECRET!,
    expiresIn: '24h',
    refreshTokenExpiry: '7d'
  },
  
  password: {
    minLength: 8,
    requireUppercase: true,
    requireNumbers: true,
    requireSpecial: true
  },
  
  rateLimiting: {
    loginAttempts: 5,
    loginWindow: 15 * 60 * 1000,  // 15 minutes
    apiRateLimit: '100/1m'
  },
  
  mfa: {
    issuer: 'YourApp',
    window: 1  // Allow 1 TOTP window of drift
  },
  
  oauth: {
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET
    },
    github: {
      clientId: process.env.GITHUB_CLIENT_ID,
      clientSecret: process.env.GITHUB_CLIENT_SECRET
    }
  }
};
```

## Environment Variables

```bash
# .env
JWT_SECRET=your-super-secret-key-min-32-chars
JWT_EXPIRY=24h
JWT_REFRESH_EXPIRY=7d

# OAuth (optional)
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=

# Security
BCRYPT_ROUNDS=12
PASSWORD_MIN_LENGTH=8

# MFA
MFA_ISSUER=YourApp
MFA_WINDOW=1

# Rate Limiting
RATE_LIMIT_LOGIN=5/15m
RATE_LIMIT_API=100/1m
```

## Testing

```bash
# Unit tests
npm run test

# Integration tests
npm run test:integration

# Coverage
npm run test:coverage
```

## Common Patterns

### TypeScript Decorators

```typescript
import { Auth, Roles, Permissions } from './auth-guard/decorators';

class UserController {
  @Auth()
  getProfile() { }
  
  @Roles(['admin'])
  getUsers() { }
  
  @Permissions(['write:users'])
  updateUser() { }
}
```

### Middleware Stack

```typescript
app.use(authMiddleware(auth));           // Verify JWT
app.use(permissionMiddleware(rbac));     // Check permissions
app.use(rateLimitMiddleware());           // Rate limiting
app.use(auditMiddleware());               // Log all auth events
```

### Error Handling

```typescript
app.use((err, req, res, next) => {
  if (err instanceof AuthError) {
    return res.status(err.statusCode).json({
      error: err.message,
      code: err.code
    });
  }
  next(err);
});
```

---

For detailed documentation, see README.md and docs/ folder.
