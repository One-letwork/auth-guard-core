/**
 * Auth-Guard-Core - TypeScript Authentication and Authorization Library
 *
 * A production-ready authentication and authorization library for Express applications.
 * Provides JWT authentication, RBAC authorization, and TypeScript decorators.
 *
 * @example
 * import {
 *   JWTAuthenticator,
 *   RBACAuthorizer,
 *   AuthGuard,
 *   PermissionGuard,
 *   createAuthMiddleware,
 *   createPermissionMiddleware
 * } from 'auth-guard-core';
 *
 * const authenticator = new JWTAuthenticator(process.env.JWT_SECRET!, process.env.JWT_REFRESH_SECRET!);
 * const authorizer = new RBACAuthorizer();
 *
 * authorizer.createRole('admin', ['user:create', 'user:read', 'user:delete']);
 * authorizer.createRole('user', ['user:read']);
 *
 * app.use(createAuthMiddleware(authenticator));
 * app.use('/admin', createPermissionMiddleware(authorizer, 'admin:write'));
 */

// Services
export { JWTAuthenticator, SignOptions, DecodedToken } from './services/authenticator';
export { RBACAuthorizer, Role, UserRole } from './services/authorizer';

// Middleware
export {
  createAuthMiddleware,
  createOptionalAuthMiddleware,
  AuthenticatedRequest,
} from './middleware/auth.middleware';
export {
  createPermissionMiddleware,
  createRoleMiddleware,
  createCustomPermissionMiddleware,
  PermissionMode,
} from './middleware/permission.middleware';

// Utilities
export {
  validateStrength,
  hashPassword,
  comparePassword,
  needsRehashing,
  generateRandomPassword,
  PasswordValidationResult,
  PasswordValidationConfig,
} from './utils/password.util';
export {
  generateRefreshToken,
  generateVerificationToken,
  encodeToken,
  decodeToken,
  hashToken,
  verifyTokenHash,
  createExpiringToken,
  verifyExpiringToken,
  generateHMACToken,
  verifyHMACToken,
} from './utils/token.util';

// Guards
export { AuthGuard, GuardedRequest } from './guards/auth.guard';
export { PermissionGuard, PermissionGuardRequest, CheckStrategy } from './guards/permission.guard';

// Decorators
export {
  initAuthDecorators,
  Authenticated,
  RequireRole,
  RequireAnyRole,
  RequireAllRoles,
  RequirePermission,
  RequireAnyPermission,
  RequireAllPermissions,
  CustomAuth,
} from './decorators/auth.decorator';
