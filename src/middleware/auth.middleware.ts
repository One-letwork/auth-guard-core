import { Request, Response, NextFunction } from 'express';
import { JWTAuthenticator } from '../services/authenticator';

/**
 * Extended Express Request with user information
 */
export interface AuthenticatedRequest extends Request {
  user?: {
    userId: string;
    email?: string;
    roles?: string[];
    permissions?: string[];
    [key: string]: any;
  };
}

/**
 * Authentication middleware factory
 * Creates Express middleware for JWT token verification
 *
 * @param authenticator - JWTAuthenticator instance
 * @param options - Middleware options
 * @returns Express middleware function
 *
 * @example
 * const authMiddleware = createAuthMiddleware(authenticator);
 * app.use('/api/protected', authMiddleware);
 */
export function createAuthMiddleware(
  authenticator: JWTAuthenticator,
  options?: {
    headerName?: string;
    cookieName?: string;
    queryParamName?: string;
  }
) {
  const headerName = options?.headerName || 'authorization';
  const cookieName = options?.cookieName;
  const queryParamName = options?.queryParamName;

  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    try {
      let token: string | null = null;

      // Try to extract token from Authorization header (Bearer token)
      const authHeader = req.get(headerName);
      if (authHeader) {
        const parts = authHeader.split(' ');
        if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') {
          token = parts[1];
        }
      }

      // Try to extract token from cookie
      if (!token && cookieName && req.cookies?.[cookieName]) {
        token = req.cookies[cookieName];
      }

      // Try to extract token from query parameter
      if (!token && queryParamName && req.query[queryParamName]) {
        token = req.query[queryParamName] as string;
      }

      if (!token) {
        res.status(401).json({
          error: 'Unauthorized',
          message: 'No authentication token provided',
        });
        return;
      }

      // Verify token
      const decoded = authenticator.verify(token);

      // Attach user info to request
      req.user = {
        userId: decoded.userId,
        email: decoded.email,
        roles: decoded.roles,
        permissions: decoded.permissions,
        ...decoded,
      };

      next();
    } catch (error) {
      const message = (error as Error).message;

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
  };
}

/**
 * Optional authentication middleware
 * Similar to createAuthMiddleware but doesn't fail if token is missing
 *
 * @param authenticator - JWTAuthenticator instance
 * @param options - Middleware options
 * @returns Express middleware function
 *
 * @example
 * const optionalAuthMiddleware = createOptionalAuthMiddleware(authenticator);
 * app.use(optionalAuthMiddleware);
 */
export function createOptionalAuthMiddleware(
  authenticator: JWTAuthenticator,
  options?: {
    headerName?: string;
    cookieName?: string;
    queryParamName?: string;
  }
) {
  const headerName = options?.headerName || 'authorization';
  const cookieName = options?.cookieName;
  const queryParamName = options?.queryParamName;

  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    try {
      let token: string | null = null;

      // Try to extract token from Authorization header
      const authHeader = req.get(headerName);
      if (authHeader) {
        const parts = authHeader.split(' ');
        if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') {
          token = parts[1];
        }
      }

      // Try to extract token from cookie
      if (!token && cookieName && req.cookies?.[cookieName]) {
        token = req.cookies[cookieName];
      }

      // Try to extract token from query parameter
      if (!token && queryParamName && req.query[queryParamName]) {
        token = req.query[queryParamName] as string;
      }

      // If token exists, try to verify it
      if (token) {
        try {
          const decoded = authenticator.verify(token);
          req.user = {
            userId: decoded.userId,
            email: decoded.email,
            roles: decoded.roles,
            permissions: decoded.permissions,
            ...decoded,
          };
        } catch (error) {
          // Token exists but is invalid - log but don't fail
          console.warn('Invalid token provided:', (error as Error).message);
        }
      }

      next();
    } catch (error) {
      // Unexpected error - still continue with optional auth
      console.error('Error in optional auth middleware:', (error as Error).message);
      next();
    }
  };
}
