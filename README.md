# Auth-Guard-Core 🔐

**Enterprise-Grade Authentication & Authorization System**

A comprehensive, production-ready authentication and authorization framework with JWT, OAuth2, RBAC, and permission management built-in.

## What is Auth-Guard-Core?

Auth-Guard-Core provides:

- ✅ **JWT Authentication** - Sign, verify, refresh tokens with security best practices
- ✅ **OAuth2/OIDC** - Google, GitHub, Microsoft, custom providers
- ✅ **Session Management** - Server-side sessions with Redis backing
- ✅ **Role-Based Access Control (RBAC)** - Flexible role and permission system
- ✅ **Middleware Pipeline** - Authentication, authorization, rate limiting
- ✅ **Guards & Decorators** - TypeScript/Express ready guards
- ✅ **Multi-Factor Authentication (MFA)** - TOTP support built-in
- ✅ **Password Security** - Bcrypt hashing, strength validation
- ✅ **Token Strategies** - Refresh tokens, sliding sessions, token rotation
- ✅ **API Key Management** - Generate, revoke, rotate API keys
- ✅ **Audit Logging** - Track all auth-related events
- ✅ **Rate Limiting** - Prevent brute force attacks

## Quick Start

### 1. Copy Auth-Guard to Your Project

```bash
cp -r auth-guard-core/src your-project/src/auth-guard
```

### 2. Install Dependencies

```bash
npm install jsonwebtoken bcryptjs redis passport passport-jwt passport-google-oauth20 speakeasy qrcode
```

### 3. Basic JWT Setup

```typescript
import { JWTAuthenticator, PermissionGuard } from '@auth-guard/index';

// Create authenticator
const auth = new JWTAuthenticator({
  secret: process.env.JWT_SECRET,
  expiresIn: '24h',
  refreshTokenExpiry: '7d'
});

// Sign token
const token = auth.sign({ userId: '123', role: 'admin' });

// Verify token
const payload = auth.verify(token);
```

### 4. Middleware Integration

```typescript
import { authMiddleware, permissionMiddleware } from '@auth-guard/middleware';

app.use(authMiddleware(auth));
app.use(permissionMiddleware(['read:posts', 'write:posts']));

app.get('/posts', (req, res) => {
  res.json({ posts: req.user.posts });
});
```

### 5. Protect Routes with Guards

```typescript
import { AuthGuard, RoleGuard } from '@auth-guard/guards';

@AuthGuard()
@RoleGuard(['admin'])
class AdminController {
  getUsers() { /* ... */ }
}
```

## Directory Structure

```
auth-guard-core/
├── src/
│   ├── middleware/
│   │   ├── auth.middleware.ts
│   │   ├── permission.middleware.ts
│   │   ├── rate-limit.middleware.ts
│   │   └── audit.middleware.ts
│   ├── strategies/
│   │   ├── jwt.strategy.ts
│   │   ├── oauth.strategy.ts
│   │   ├── session.strategy.ts
│   │   └── api-key.strategy.ts
│   ├── services/
│   │   ├── authenticator.ts
│   │   ├── authorizer.ts
│   │   ├── session-manager.ts
│   │   └── mfa-manager.ts
│   ├── guards/
│   │   ├── auth.guard.ts
│   │   ├── role.guard.ts
│   │   ├── permission.guard.ts
│   │   └── rate-limit.guard.ts
│   ├── decorators/
│   │   ├── auth.decorator.ts
│   │   ├── roles.decorator.ts
│   │   ├── permissions.decorator.ts
│   │   └── public.decorator.ts
│   ├── utils/
│   │   ├── password.util.ts
│   │   ├── token.util.ts
│   │   ├── crypto.util.ts
│   │   └── validators.util.ts
│   ├── types/
│   │   ├── index.ts
│   │   ├── jwt.types.ts
│   │   ├── oauth.types.ts
│   │   └── rbac.types.ts
│   └── index.ts
├── examples/
│   ├── express-jwt.ts
│   ├── express-oauth.ts
│   ├── express-rbac.ts
│   ├── express-mfa.ts
│   └── nestjs-integration.ts
├── tests/
│   └── unit/
│       ├── jwt.test.ts
│       ├── oauth.test.ts
│       ├── rbac.test.ts
│       └── mfa.test.ts
├── docs/
│   ├── JWT.md
│   ├── OAUTH.md
│   ├── RBAC.md
│   ├── MFA.md
│   ├── API_KEYS.md
│   └── SECURITY.md
├── package.json
├── tsconfig.json
├── GETTING_STARTED.md
├── INTEGRATION.md
└── README.md
```

## Key Features

### 🔑 JWT Authentication

```typescript
// Sign token
const token = auth.sign(payload, { expiresIn: '24h' });

// Verify token
const payload = auth.verify(token);

// Refresh token
const newToken = auth.refresh(refreshToken);
```

### 🏠 RBAC - Role-Based Access Control

```typescript
const authorizer = new RBACAuthorizer();

// Define roles
authorizer.createRole('admin', ['read:users', 'write:users', 'delete:users']);
authorizer.createRole('user', ['read:profile', 'write:profile']);

// Check permission
if (authorizer.hasPermission(user.role, 'write:users')) {
  // Allow operation
}
```

### 🔐 Multi-Factor Authentication

```typescript
const mfa = new MFAManager();

// Setup MFA
const secret = mfa.generateSecret(userId);
const qrCode = mfa.generateQRCode(secret);

// Verify MFA
const isValid = mfa.verify(token, secret);
```

### 🔗 OAuth2 Integration

```typescript
const oauth = new OAuthStrategy({
  providers: {
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET
    }
  }
});

// Handle callback
const user = await oauth.authenticate('google', code);
```

### 🛡️ Middleware Stack

```typescript
// Apply all security middleware
app.use(authMiddleware(auth));           // Verify JWT
app.use(permissionMiddleware(auth));     // Check permissions
app.use(rateLimitMiddleware());           // Rate limiting
app.use(auditMiddleware());               // Audit logging
```

## Security Best Practices

✅ **Token Security**
- Tokens stored in secure HTTP-only cookies
- Refresh tokens have separate expiry
- Token rotation on sensitive operations

✅ **Password Security**
- Bcrypt with 12 rounds
- Strength validation (min 8 chars, mixed case, numbers)
- No plaintext passwords in logs

✅ **RBAC Security**
- Principle of least privilege
- Audit all permission changes
- Regular permission reviews

✅ **Rate Limiting**
- Prevent brute force on login (5 attempts/15min)
- API key rate limits (100 req/min)
- Gradual backoff

✅ **Audit Logging**
- Log all authentication events
- Track permission changes
- Monitor suspicious activity

## Integration Examples

### Express + JWT

```typescript
import { JWTAuthenticator, authMiddleware } from '@auth-guard';

const auth = new JWTAuthenticator({
  secret: process.env.JWT_SECRET
});

app.post('/login', async (req, res) => {
  const user = await db.users.findByEmail(req.body.email);
  if (!user || !auth.comparePassword(req.body.password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  
  const token = auth.sign({ userId: user.id, role: user.role });
  res.json({ token });
});

app.use(authMiddleware(auth));

app.get('/profile', (req, res) => {
  res.json({ user: req.user });
});
```

### Express + RBAC + TOTP

```typescript
const mfa = new MFAManager();
const auth = new JWTAuthenticator({ secret });

app.post('/auth/mfa/setup', authMiddleware(auth), async (req, res) => {
  const secret = mfa.generateSecret(req.user.id);
  const qrCode = mfa.generateQRCode(secret);
  res.json({ qrCode });
});

app.post('/auth/mfa/verify', async (req, res) => {
  const isValid = mfa.verify(req.body.token, req.user.mfaSecret);
  if (!isValid) return res.status(401).json({ error: 'Invalid token' });
  
  const token = auth.sign({ userId: req.user.id, mfaVerified: true });
  res.json({ token });
});
```

## API Reference

### JWTAuthenticator

```typescript
new JWTAuthenticator(options)
  .sign(payload, opts?) : string
  .verify(token) : object
  .refresh(refreshToken) : string
  .comparePassword(plain, hash) : boolean
  .hashPassword(password) : string
```

### RBACAuthorizer

```typescript
new RBACAuthorizer()
  .createRole(name, permissions) : void
  .assignRole(userId, roleName) : void
  .hasPermission(role, permission) : boolean
  .revokePermission(role, permission) : void
```

### MFAManager

```typescript
new MFAManager()
  .generateSecret(userId) : string
  .generateQRCode(secret) : string
  .verify(token, secret) : boolean
  .backupCodes(userId) : string[]
```

## Configuration

```bash
# .env
JWT_SECRET=your-secret-key
JWT_EXPIRY=24h
JWT_REFRESH_EXPIRY=7d

OAUTH_GOOGLE_ID=xxx
OAUTH_GOOGLE_SECRET=xxx
OAUTH_GITHUB_ID=xxx
OAUTH_GITHUB_SECRET=xxx

MFA_ISSUER=YourApp
MFA_WINDOW=1

RATE_LIMIT_LOGIN=5/15m
RATE_LIMIT_API=100/1m
```

## Testing

```bash
npm run test
npm run test:coverage
npm run test:integration
```

## Common Use Cases

✅ **User Registration + Login**
✅ **Social Login (Google, GitHub, etc)**
✅ **Protected API Routes**
✅ **Role-based Dashboard Access**
✅ **Permission-based Features**
✅ **Multi-Factor Authentication**
✅ **Session Management**
✅ **API Key Management**

---

**Enterprise-grade security. Framework-agnostic patterns. Production-ready.** 🔐
