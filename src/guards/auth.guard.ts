import { Request, Response, NextFunction } from 'express';
import { JWTAuthenticator } from '../services/authenticator';

/**
 * Extended Express Request with authenticated user
 */
export interface GuardedRequest extends Request {
  user?: {
    userId: string;
    email?: string;
    roles?: string[];
    permissions?: string[];
    [key: string]: any;
  };
}

/**
 * Auth Guard class for protecting routes
 * Provides methods for creating authentication guards
 */
export class AuthGuard {
  private authenticator: JWTAuthenticator;
  private headerName: string;
  private cookieName?: string;
  private queryParamName?: string;

  /**
   * Initialize the AuthGuard
   * @param authenticator - JWTAuthenticator instance
   * @param options - Configuration options
   */
  constructor(
    authenticator: JWTAuthenticator,
    options?: {
      headerName?: string;
      cookieName?: string;
      queryParamName?: string;
    }
  ) {
    this.authenticator = authenticator;
    this.headerName = options?.headerName || 'authorization';
    this.cookieName = options?.cookieName;
    this.queryParamName = options?.queryParamName;
  }

  /**
   * Guard middleware that requires authentication
   * Verifies JWT token and attaches user to request
   *
   * @returns Express middleware function
   *
   * @example
   * const authGuard = new AuthGuard(authenticator);
   * app.get('/api/profile', authGuard.guard(), (req, res) => {
   *   res.json(req.user);
   * });
   */
  public guard() {
    return (req: GuardedRequest, res: Response, next: NextFunction): void => {
      try {
        const token = this.extractToken(req);

        if (!token) {
          res.status(401).json({
            error: 'Unauthorized',
            message: 'No authentication token provided',
          });
          return;
        }

        const decoded = this.authenticator.verify(token);

        req.user = {
          userId: decoded.userId,
          email: decoded.email,
          roles: decoded.roles,
          permissions: decoded.permissions,
          ...decoded,
        };

        next();
      } catch (error) {
        this.handleAuthError(error as Error, res);
      }
    };
  }

  /**
   * Optional guard middleware
   * Similar to guard() but doesn't fail if token is missing
   *
   * @returns Express middleware function
   *
   * @example
   * const authGuard = new AuthGuard(authenticator);
   * app.use(authGuard.optionalGuard());
   */
  public optionalGuard() {
    return (req: GuardedRequest, res: Response, next: NextFunction): void => {
      try {
        const token = this.extractToken(req);

        if (token) {
          try {
            const decoded = this.authenticator.verify(token);
            req.user = {
              userId: decoded.userId,
              email: decoded.email,
              roles: decoded.roles,
              permissions: decoded.permissions,
              ...decoded,
            };
          } catch (error) {
            console.warn('Invalid token provided:', (error as Error).message);
          }
        }

        next();
      } catch (error) {
        console.error('Error in optional guard:', (error as Error).message);
        next();
      }
    };
  }

  /**
   * Guard that checks for specific user
   * @param userIdParam - Request parameter name containing user ID (default: 'userId')
   * @returns Express middleware function
   *
   * @example
   * app.get('/api/users/:userId/profile', authGuard.ownerGuard('userId'));
   */
  public ownerGuard(userIdParam: string = 'userId') {
    return (req: GuardedRequest, res: Response, next: NextFunction): void => {
      try {
        const token = this.extractToken(req);

        if (!token) {
          res.status(401).json({
            error: 'Unauthorized',
            message: 'No authentication token provided',
          });
          return;
        }

        const decoded = this.authenticator.verify(token);

        const requestedUserId = req.params[userIdParam];
        if (decoded.userId !== requestedUserId) {
          res.status(403).json({
            error: 'Forbidden',
            message: 'You do not have access to this resource',
          });
          return;
        }

        req.user = {
          userId: decoded.userId,
          email: decoded.email,
          roles: decoded.roles,
          permissions: decoded.permissions,
          ...decoded,
        };

        next();
      } catch (error) {
        this.handleAuthError(error as Error, res);
      }
    };
  }

  /**
   * Guard for role-based access
   * @param requiredRoles - Array of required role names
   * @returns Function that returns Express middleware
   *
   * @example
   * app.delete('/api/users/:id', authGuard.roleGuard(['admin', 'moderator']));
   */
  public roleGuard(requiredRoles: string[]) {
    return (req: GuardedRequest, res: Response, next: NextFunction): void => {
      try {
        const token = this.extractToken(req);

        if (!token) {
          res.status(401).json({
            error: 'Unauthorized',
            message: 'No authentication token provided',
          });
          return;
        }

        const decoded = this.authenticator.verify(token);

        const userRoles = decoded.roles || [];
        const hasRequiredRole = requiredRoles.some(role => userRoles.includes(role));

        if (!hasRequiredRole) {
          res.status(403).json({
            error: 'Forbidden',
            message: 'Required role not found',
            requiredRoles,
          });
          return;
        }

        req.user = {
          userId: decoded.userId,
          email: decoded.email,
          roles: decoded.roles,
          permissions: decoded.permissions,
          ...decoded,
        };

        next();
      } catch (error) {
        this.handleAuthError(error as Error, res);
      }
    };
  }

  /**
   * Guard for permission-based access
   * @param requiredPermissions - Array of required permissions
   * @param requireAll - If true, user must have ALL permissions. If false, any permission is sufficient
   * @returns Function that returns Express middleware
   *
   * @example
   * app.post('/api/users', authGuard.permissionGuard(['user:create']));
   * app.delete('/api/users/:id', authGuard.permissionGuard(['user:delete', 'admin:delete'], true));
   */
  public permissionGuard(requiredPermissions: string[], requireAll: boolean = true) {
    return (req: GuardedRequest, res: Response, next: NextFunction): void => {
      try {
        const token = this.extractToken(req);

        if (!token) {
          res.status(401).json({
            error: 'Unauthorized',
            message: 'No authentication token provided',
          });
          return;
        }

        const decoded = this.authenticator.verify(token);

        const userPermissions = decoded.permissions || [];
        let hasRequiredPermission = false;

        if (requireAll) {
          hasRequiredPermission = requiredPermissions.every(permission =>
            userPermissions.includes(permission)
          );
        } else {
          hasRequiredPermission = requiredPermissions.some(permission =>
            userPermissions.includes(permission)
          );
        }

        if (!hasRequiredPermission) {
          res.status(403).json({
            error: 'Forbidden',
            message: 'Insufficient permissions',
            requiredPermissions,
          });
          return;
        }

        req.user = {
          userId: decoded.userId,
          email: decoded.email,
          roles: decoded.roles,
          permissions: decoded.permissions,
          ...decoded,
        };

        next();
      } catch (error) {
        this.handleAuthError(error as Error, res);
      }
    };
  }

  /**
   * Extract token from request
   * Tries multiple sources: header, cookie, query param
   */
  private extractToken(req: Request): string | null {
    // Try Authorization header
    const authHeader = req.get(this.headerName);
    if (authHeader) {
      const parts = authHeader.split(' ');
      if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') {
        return parts[1];
      }
    }

    // Try cookie
    if (this.cookieName && req.cookies?.[this.cookieName]) {
      return req.cookies[this.cookieName];
    }

    // Try query parameter
    if (this.queryParamName && req.query[this.queryParamName]) {
      return req.query[this.queryParamName] as string;
    }

    return null;
  }

  /**
   * Handle authentication errors
   */
  private handleAuthError(error: Error, res: Response): void {
    const message = error.message;

    if (message === 'Token has expired') {
      res.status(401).json({
        error: 'TokenExpired',
        message: 'Authentication token has expired',
      });
      return;
    }

    if (message === 'Invalid token') {
      res.status(401).json({
        error: 'InvalidToken',
        message: 'Invalid authentication token',
      });
      return;
    }

    res.status(401).json({
      error: 'Unauthorized',
      message: 'Authentication failed',
    });
  }
}
