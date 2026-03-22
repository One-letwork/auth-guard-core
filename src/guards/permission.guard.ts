import { Request, Response, NextFunction } from 'express';
import { RBACAuthorizer } from '../services/authorizer';

/**
 * Extended Express Request with user information
 */
export interface PermissionGuardRequest extends Request {
  user?: {
    userId: string;
    email?: string;
    roles?: string[];
    permissions?: string[];
    [key: string]: any;
  };
}

/**
 * Permission check strategy
 */
export enum CheckStrategy {
  /** User must have ALL specified permissions */
  ALL = 'all',
  /** User must have ANY of the specified permissions */
  ANY = 'any',
}

/**
 * PermissionGuard class for role-based access control
 * Provides methods for protecting routes based on permissions and roles
 */
export class PermissionGuard {
  private authorizer: RBACAuthorizer;

  /**
   * Initialize the PermissionGuard
   * @param authorizer - RBACAuthorizer instance
   */
  constructor(authorizer: RBACAuthorizer) {
    this.authorizer = authorizer;
  }

  /**
   * Guard that checks if user has required permissions
   * @param requiredPermissions - String or array of required permissions
   * @param strategy - Check strategy (ALL or ANY)
   * @returns Function that returns Express middleware
   *
   * @example
   * const permGuard = new PermissionGuard(authorizer);
   *
   * // Require single permission
   * app.post('/api/users', permGuard.permissions('user:create'));
   *
   * // Require any of multiple permissions
   * app.delete('/api/users/:id', permGuard.permissions(['user:delete', 'admin:delete'], CheckStrategy.ANY));
   */
  public permissions(requiredPermissions: string | string[], strategy: CheckStrategy = CheckStrategy.ALL) {
    const permissions = Array.isArray(requiredPermissions) ? requiredPermissions : [requiredPermissions];

    if (permissions.length === 0) {
      throw new Error('At least one permission must be specified');
    }

    return (req: PermissionGuardRequest, res: Response, next: NextFunction): void => {
      this.checkPermissions(req, res, next, permissions, strategy);
    };
  }

  /**
   * Guard that checks if user has a specific role
   * @param requiredRoles - String or array of required role names
   * @returns Function that returns Express middleware
   *
   * @example
   * const permGuard = new PermissionGuard(authorizer);
   * app.delete('/api/admin', permGuard.roles('admin'));
   * app.patch('/api/moderate', permGuard.roles(['admin', 'moderator']));
   */
  public roles(requiredRoles: string | string[]) {
    const roles = Array.isArray(requiredRoles) ? requiredRoles : [requiredRoles];

    if (roles.length === 0) {
      throw new Error('At least one role must be specified');
    }

    return (req: PermissionGuardRequest, res: Response, next: NextFunction): void => {
      this.checkRoles(req, res, next, roles);
    };
  }

  /**
   * Guard for owner-only access
   * Checks if user ID matches a request parameter
   * @param paramName - Name of the request parameter containing user ID
   * @returns Function that returns Express middleware
   *
   * @example
   * const permGuard = new PermissionGuard(authorizer);
   * app.get('/api/users/:userId/profile', permGuard.owner('userId'));
   */
  public owner(paramName: string = 'userId') {
    return (req: PermissionGuardRequest, res: Response, next: NextFunction): void => {
      if (!req.user || !req.user.userId) {
        res.status(401).json({
          error: 'Unauthorized',
          message: 'Authentication required',
        });
        return;
      }

      const requestedId = req.params[paramName];
      if (req.user.userId !== requestedId) {
        res.status(403).json({
          error: 'Forbidden',
          message: 'You do not have access to this resource',
        });
        return;
      }

      next();
    };
  }

  /**
   * Guard for combined role and permission checks
   * User must have required role AND at least one required permission
   * @param role - Required role name
   * @param permissions - Required permissions
   * @returns Function that returns Express middleware
   *
   * @example
   * const permGuard = new PermissionGuard(authorizer);
   * app.delete('/api/users/:id', permGuard.roleAndPermission('admin', ['user:delete']));
   */
  public roleAndPermission(role: string, permissions: string | string[]) {
    const perms = Array.isArray(permissions) ? permissions : [permissions];

    return (req: PermissionGuardRequest, res: Response, next: NextFunction): void => {
      if (!req.user || !req.user.userId) {
        res.status(401).json({
          error: 'Unauthorized',
          message: 'Authentication required',
        });
        return;
      }

      const userId = req.user.userId;
      const userRoles = this.authorizer.getUserRoles(userId);

      // Check role
      if (!userRoles.includes(role)) {
        res.status(403).json({
          error: 'Forbidden',
          message: 'Required role not found',
          requiredRole: role,
        });
        return;
      }

      // Check permissions
      const hasPermission = perms.some(permission => this.authorizer.userHasPermission(userId, permission));

      if (!hasPermission) {
        res.status(403).json({
          error: 'Forbidden',
          message: 'Insufficient permissions',
          requiredPermissions: perms,
        });
        return;
      }

      next();
    };
  }

  /**
   * Custom guard with custom permission logic
   * @param checkFunction - Async function that returns true if access is allowed
   * @returns Function that returns Express middleware
   *
   * @example
   * const permGuard = new PermissionGuard(authorizer);
   * app.get('/api/posts/:id/edit', permGuard.custom(async (req) => {
   *   const post = await getPost(req.params.id);
   *   return post.authorId === req.user?.userId;
   * }));
   */
  public custom(checkFunction: (req: PermissionGuardRequest) => boolean | Promise<boolean>) {
    return async (req: PermissionGuardRequest, res: Response, next: NextFunction): Promise<void> => {
      try {
        if (!req.user || !req.user.userId) {
          res.status(401).json({
            error: 'Unauthorized',
            message: 'Authentication required',
          });
          return;
        }

        const hasAccess = await checkFunction(req);

        if (!hasAccess) {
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

  /**
   * Check permissions logic
   */
  private checkPermissions(
    req: PermissionGuardRequest,
    res: Response,
    next: NextFunction,
    permissions: string[],
    strategy: CheckStrategy
  ): void {
    if (!req.user || !req.user.userId) {
      res.status(401).json({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
      return;
    }

    const userId = req.user.userId;
    let hasPermission = false;

    if (strategy === CheckStrategy.ALL) {
      hasPermission = this.authorizer.userHasAllPermissions(userId, permissions);
    } else if (strategy === CheckStrategy.ANY) {
      hasPermission = this.authorizer.userHasAnyPermission(userId, permissions);
    }

    if (!hasPermission) {
      res.status(403).json({
        error: 'Forbidden',
        message: 'Insufficient permissions',
        requiredPermissions: permissions,
        strategy,
      });
      return;
    }

    next();
  }

  /**
   * Check roles logic
   */
  private checkRoles(
    req: PermissionGuardRequest,
    res: Response,
    next: NextFunction,
    roles: string[]
  ): void {
    if (!req.user || !req.user.userId) {
      res.status(401).json({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
      return;
    }

    const userId = req.user.userId;
    const userRoles = this.authorizer.getUserRoles(userId);

    const hasRequiredRole = roles.some(role => userRoles.includes(role));

    if (!hasRequiredRole) {
      res.status(403).json({
        error: 'Forbidden',
        message: 'Required role not found',
        requiredRoles: roles,
        userRoles,
      });
      return;
    }

    next();
  }
}
