import { Request, Response, NextFunction } from 'express';
import { RBACAuthorizer } from '../services/authorizer';
import { AuthenticatedRequest } from './auth.middleware';

/**
 * Permission check mode
 */
export enum PermissionMode {
  /** Require ALL specified permissions */
  ALL = 'all',
  /** Require ANY of the specified permissions */
  ANY = 'any',
}

/**
 * Create permission middleware factory
 * Checks if authenticated user has required permissions
 *
 * @param authorizer - RBACAuthorizer instance
 * @param requiredPermissions - String or array of permission strings
 * @param mode - Permission check mode (ALL or ANY)
 * @returns Express middleware function
 *
 * @throws Error if user is not authenticated (no req.user)
 *
 * @example
 * // Require all permissions
 * app.get('/api/admin', createPermissionMiddleware(authorizer, ['admin:read', 'admin:write']));
 *
 * // Require any permission
 * app.get('/api/edit', createPermissionMiddleware(authorizer, ['user:write', 'admin:write'], PermissionMode.ANY));
 */
export function createPermissionMiddleware(
  authorizer: RBACAuthorizer,
  requiredPermissions: string | string[],
  mode: PermissionMode = PermissionMode.ALL
) {
  const permissions = Array.isArray(requiredPermissions) ? requiredPermissions : [requiredPermissions];

  if (permissions.length === 0) {
    throw new Error('At least one permission must be specified');
  }

  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    // Check if user is authenticated
    if (!req.user || !req.user.userId) {
      res.status(401).json({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
      return;
    }

    const userId = req.user.userId;
    let hasRequiredPermission = false;

    if (mode === PermissionMode.ALL) {
      // User must have ALL permissions
      hasRequiredPermission = authorizer.userHasAllPermissions(userId, permissions);
    } else if (mode === PermissionMode.ANY) {
      // User must have ANY permission
      hasRequiredPermission = authorizer.userHasAnyPermission(userId, permissions);
    }

    if (!hasRequiredPermission) {
      res.status(403).json({
        error: 'Forbidden',
        message: 'Insufficient permissions',
        requiredPermissions: permissions,
      });
      return;
    }

    next();
  };
}

/**
 * Create role-based middleware factory
 * Checks if authenticated user has one of the required roles
 *
 * @param authorizer - RBACAuthorizer instance
 * @param requiredRoles - String or array of role names
 * @returns Express middleware function
 *
 * @example
 * app.delete('/api/users/:id', createRoleMiddleware(authorizer, ['admin', 'moderator']));
 */
export function createRoleMiddleware(authorizer: RBACAuthorizer, requiredRoles: string | string[]) {
  const roles = Array.isArray(requiredRoles) ? requiredRoles : [requiredRoles];

  if (roles.length === 0) {
    throw new Error('At least one role must be specified');
  }

  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    // Check if user is authenticated
    if (!req.user || !req.user.userId) {
      res.status(401).json({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
      return;
    }

    const userId = req.user.userId;
    const userRoles = authorizer.getUserRoles(userId);

    // Check if user has any of the required roles
    const hasRequiredRole = roles.some(role => userRoles.includes(role));

    if (!hasRequiredRole) {
      res.status(403).json({
        error: 'Forbidden',
        message: 'Required role not found',
        requiredRoles: roles,
        userRoles: userRoles,
      });
      return;
    }

    next();
  };
}

/**
 * Create custom permission check middleware
 * Allows custom logic for permission checks
 *
 * @param checkFunction - Async function that returns true if permission is granted
 * @returns Express middleware function
 *
 * @example
 * const customMiddleware = createCustomPermissionMiddleware(async (req) => {
 *   return req.user?.userId === req.params.userId;
 * });
 * app.get('/api/users/:userId', customMiddleware);
 */
export function createCustomPermissionMiddleware(
  checkFunction: (req: AuthenticatedRequest) => boolean | Promise<boolean>
) {
  return async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
    try {
      // Check if user is authenticated
      if (!req.user || !req.user.userId) {
        res.status(401).json({
          error: 'Unauthorized',
          message: 'Authentication required',
        });
        return;
      }

      const hasPermission = await checkFunction(req);

      if (!hasPermission) {
        res.status(403).json({
          error: 'Forbidden',
          message: 'Permission denied',
        });
        return;
      }

      next();
    } catch (error) {
      res.status(500).json({
        error: 'Internal Server Error',
        message: 'Permission check failed',
      });
    }
  };
}
