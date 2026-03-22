# Integrating Auth-Guard-Core

This guide covers integrating Auth-Guard-Core into your project.

## Quick Integration

### Option 1: Copy Source Files

```bash
# Copy the src folder
cp -r auth-guard-core/src your-project/src/auth-guard

# Or selective copy
cp auth-guard-core/src/services/*.ts your-project/src/services/
cp auth-guard-core/src/middleware/*.ts your-project/src/middleware/
```

### Option 2: Use as Package

If you want to share across multiple projects:

```bash
# Publish auth-guard-core as npm package
cd auth-guard-core
npm publish

# In other projects
npm install @your-org/auth-guard-core
```

## Framework Integration

### Express.js

```typescript
import express from 'express';
import { JWTAuthenticator, authMiddleware } from '@auth-guard/index';

const app = express();
const auth = new JWTAuthenticator({ secret: process.env.JWT_SECRET });

// Register routes
app.post('/auth/login', async (req, res) => {
  // Login implementation
});

// Protect routes
app.use(authMiddleware(auth));

app.get('/protected', (req, res) => {
  res.json({ user: req.user });
});
```

### NestJS

```typescript
import { Module } from '@nestjs/common';
import { JWTAuthenticator } from '@auth-guard/index';

@Module({
  providers: [
    {
      provide: 'AUTH',
      useValue: new JWTAuthenticator({ 
        secret: process.env.JWT_SECRET 
      })
    }
  ]
})
export class AuthModule {}
```

### Fastify

```typescript
import fastify from 'fastify';
import { JWTAuthenticator, authMiddleware } from '@auth-guard/index';

const app = fastify();
const auth = new JWTAuthenticator({ secret: process.env.JWT_SECRET });

app.register(async (app) => {
  app.addHook('onRequest', authMiddleware(auth));
});
```

## Integration Steps

### 1. Set Up Environment

```bash
# .env
JWT_SECRET=your-secret-key
JWT_EXPIRY=24h
JWT_REFRESH_EXPIRY=7d
BCRYPT_ROUNDS=12
```

### 2. Create Auth Service

```typescript
// src/services/auth.service.ts
import { JWTAuthenticator, RBACAuthorizer } from '@auth-guard/index';

export class AuthService {
  private jwt: JWTAuthenticator;
  private rbac: RBACAuthorizer;
  
  constructor() {
    this.jwt = new JWTAuthenticator({
      secret: process.env.JWT_SECRET!,
      expiresIn: process.env.JWT_EXPIRY
    });
    
    this.rbac = new RBACAuthorizer();
    this.setupRoles();
  }
  
  private setupRoles() {
    this.rbac.createRole('admin', [
      'read:users',
      'write:users',
      'delete:users'
    ]);
    
    this.rbac.createRole('user', [
      'read:profile',
      'write:profile'
    ]);
  }
  
  async login(email: string, password: string) {
    const user = await db.users.findByEmail(email);
    if (!user || !this.jwt.comparePassword(password, user.passwordHash)) {
      throw new UnauthorizedError('Invalid credentials');
    }
    
    return {
      token: this.jwt.sign({ userId: user.id, role: user.role }),
      user
    };
  }
  
  verifyToken(token: string) {
    return this.jwt.verify(token);
  }
}
```

### 3. Create Routes

```typescript
// src/routes/auth.routes.ts
import { Router } from 'express';
import { AuthService } from '@services/auth.service';
import { authMiddleware } from '@auth-guard/middleware';

const router = Router();
const authService = new AuthService();

router.post('/login', async (req, res) => {
  try {
    const result = await authService.login(
      req.body.email,
      req.body.password
    );
    res.json(result);
  } catch (error) {
    res.status(401).json({ error: error.message });
  }
});

router.get('/profile', authMiddleware(authService.jwt), (req, res) => {
  res.json({ user: req.user });
});

export default router;
```

### 4. Apply Middleware

```typescript
// src/app.ts
import authRoutes from '@routes/auth.routes';
import { authMiddleware } from '@auth-guard/middleware';

app.use('/auth', authRoutes);
app.use(authMiddleware(authService.jwt));

// Protected routes
app.get('/protected', (req, res) => {
  res.json({ user: req.user });
});
```

## Customization

### Custom Password Validation

```typescript
import { JWTAuthenticator } from '@auth-guard/index';

class CustomAuthenticator extends JWTAuthenticator {
  validatePassword(password: string) {
    const rules = [
      password.length >= 12,           // Longer password
      /[A-Z]/.test(password),          // Uppercase
      /[a-z]/.test(password),          // Lowercase
      /[0-9]/.test(password),          // Numbers
      /[!@#$%^&*]/.test(password),     // Special chars
    ];
    
    return rules.filter(Boolean).length >= 4;
  }
}
```

### Custom RBAC Logic

```typescript
import { RBACAuthorizer } from '@auth-guard/index';

class DynamicRBACAuthorizer extends RBACAuthorizer {
  async hasPermission(
    userId: string,
    resource: string,
    action: string
  ): Promise<boolean> {
    // Check database for dynamic permissions
    const permission = await db.permissions.findOne({
      userId,
      resource,
      action
    });
    
    return !!permission;
  }
}
```

### Custom Token Claims

```typescript
const token = auth.sign({
  userId: user.id,
  email: user.email,
  role: user.role,
  // Custom claims
  organization: user.organization,
  team: user.team,
  customData: user.customData
});
```

## Database Schema

### Users Table

```sql
CREATE TABLE users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email VARCHAR(255) UNIQUE NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(50) NOT NULL DEFAULT 'user',
  mfa_enabled BOOLEAN DEFAULT false,
  mfa_secret VARCHAR(255),
  is_active BOOLEAN DEFAULT true,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

### Refresh Tokens Table

```sql
CREATE TABLE refresh_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token VARCHAR(255) UNIQUE NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens(expires_at);
```

### Roles & Permissions Table

```sql
CREATE TABLE roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(100) UNIQUE NOT NULL,
  description TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE role_permissions (
  role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission VARCHAR(100) NOT NULL,
  PRIMARY KEY (role_id, permission)
);

CREATE TABLE user_roles (
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, role_id)
);
```

### Audit Logs Table

```sql
CREATE TABLE audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id),
  action VARCHAR(100) NOT NULL,
  resource VARCHAR(100) NOT NULL,
  status VARCHAR(20) NOT NULL,
  details JSONB,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at);
```

## Testing

```typescript
// tests/auth.test.ts
import { JWTAuthenticator } from '@auth-guard/index';

describe('Authentication', () => {
  let auth: JWTAuthenticator;
  
  beforeEach(() => {
    auth = new JWTAuthenticator({
      secret: 'test-secret'
    });
  });
  
  it('should sign and verify token', () => {
    const token = auth.sign({ userId: '123' });
    const payload = auth.verify(token);
    expect(payload.userId).toBe('123');
  });
});
```

## Best Practices

✅ **Always hash passwords** before storage
✅ **Use HTTPS** in production
✅ **Rotate JWT secrets** periodically
✅ **Implement rate limiting** on auth endpoints
✅ **Log auth events** for audit trails
✅ **Enable MFA** for admin users
✅ **Use secure HTTP-only cookies** for tokens
✅ **Implement token refresh** for sliding sessions
✅ **Monitor for suspicious activity** (brute force attempts)
✅ **Regular security audits** of auth code

---

See GETTING_STARTED.md and README.md for more details.
