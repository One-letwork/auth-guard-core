import { RBACAuthorizer } from '../services/authorizer';
import { CheckStrategy } from '../guards/permission.guard';

/**
 * Decorator context for auth operations
 */
interface DecoratorContext {
  authorizer?: RBACAuthorizer;
}

const decoratorContext: DecoratorContext = {};

/**
 * Initialize decorator context
 * @param authorizer - RBACAuthorizer instance
 *
 * @example
 * import { initAuthDecorators } from './decorators/auth.decorator';
 * initAuthDecorators(authorizer);
 */
export function initAuthDecorators(authorizer: RBACAuthorizer): void {
  decoratorContext.authorizer = authorizer;
}

/**
 * Method decorator that requires authentication
 * Checks if user object exists and has userId
 *
 * @returns Method decorator function
 *
 * @example
 * class UserService {
 *   @Authenticated()
 *   getUserProfile(user: any) {
 *     return { id: user.userId };
 *   }
 * }
 */
export function Authenticated() {
  return function (target: any, propertyKey: string, descriptor: PropertyDescriptor) {
    const originalMethod = descriptor.value;

    descriptor.value = function (...args: any[]) {
      const user = args[0];

      if (!user || !user.userId) {
        throw new Error('Authentication required: User not authenticated');
      }

      return originalMethod.apply(this, args);
    };

    return descriptor;
  };
}

/**
 * Method decorator that requires specific role
 * @param role - Required role name
 * @returns Method decorator function
 *
 * @example
 * class AdminService {
 *   @RequireRole('admin')
 *   deleteUser(user: any, userId: string) {
 *     // Delete user
 *   }
 * }
 */
export function RequireRole(role: string) {
  return function (target: any, propertyKey: string, descriptor: PropertyDescriptor) {
    const originalMethod = descriptor.value;

    descriptor.value = function (...args: any[]) {
      const user = args[0];

      if (!user || !user.userId) {
        throw new Error('Authentication required: User not authenticated');
      }

      if (!decoratorContext.authorizer) {
        throw new Error('Authorizer not initialized. Call initAuthDecorators first');
      }

      const userRoles = decoratorContext.authorizer.getUserRoles(user.userId);

      if (!userRoles.includes(role)) {
        throw new Error(`Authorization failed: Required role "${role}" not found`);
      }

      return originalMethod.apply(this, args);
    };

    return descriptor;
  };
}

/**
 * Method decorator that requires any of specified roles
 * @param roles - Array of role names
 * @returns Method decorator function
 *
 * @example
 * class ModeratorService {
 *   @RequireAnyRole(['admin', 'moderator'])
 *   banUser(user: any, userId: string) {
 *     // Ban user
 *   }
 * }
 */
export function RequireAnyRole(roles: string[]) {
  return function (target: any, propertyKey: string, descriptor: PropertyDescriptor) {
    const originalMethod = descriptor.value;

    descriptor.value = function (...args: any[]) {
      const user = args[0];

      if (!user || !user.userId) {
        throw new Error('Authentication required: User not authenticated');
      }

      if (!decoratorContext.authorizer) {
        throw new Error('Authorizer not initialized. Call initAuthDecorators first');
      }

      const userRoles = decoratorContext.authorizer.getUserRoles(user.userId);
      const hasRole = roles.some(role => userRoles.includes(role));

      if (!hasRole) {
        throw new Error(`Authorization failed: None of the required roles ${roles.join(', ')} found`);
      }

      return originalMethod.apply(this, args);
    };

    return descriptor;
  };
}

/**
 * Method decorator that requires all specified roles
 * @param roles - Array of role names
 * @returns Method decorator function
 *
 * @example
 * class SuperAdminService {
 *   @RequireAllRoles(['admin', 'auditor'])
 *   auditLog(user: any) {
 *     // Get audit log
 *   }
 * }
 */
export function RequireAllRoles(roles: string[]) {
  return function (target: any, propertyKey: string, descriptor: PropertyDescriptor) {
    const originalMethod = descriptor.value;

    descriptor.value = function (...args: any[]) {
      const user = args[0];

      if (!user || !user.userId) {
        throw new Error('Authentication required: User not authenticated');
      }

      if (!decoratorContext.authorizer) {
        throw new Error('Authorizer not initialized. Call initAuthDecorators first');
      }

      const userRoles = decoratorContext.authorizer.getUserRoles(user.userId);
      const hasAllRoles = roles.every(role => userRoles.includes(role));

      if (!hasAllRoles) {
        throw new Error(`Authorization failed: All of the required roles ${roles.join(', ')} not found`);
      }

      return originalMethod.apply(this, args);
    };

    return descriptor;
  };
}

/**
 * Method decorator that requires specific permission
 * @param permission - Required permission string
 * @returns Method decorator function
 *
 * @example
 * class DataService {
 *   @RequirePermission('data:export')
 *   exportData(user: any) {
 *     // Export data
 *   }
 * }
 */
export function RequirePermission(permission: string) {
  return function (target: any, propertyKey: string, descriptor: PropertyDescriptor) {
    const originalMethod = descriptor.value;

    descriptor.value = function (...args: any[]) {
      const user = args[0];

      if (!user || !user.userId) {
        throw new Error('Authentication required: User not authenticated');
      }

      if (!decoratorContext.authorizer) {
        throw new Error('Authorizer not initialized. Call initAuthDecorators first');
      }

      if (!decoratorContext.authorizer.userHasPermission(user.userId, permission)) {
        throw new Error(`Authorization failed: Required permission "${permission}" not found`);
      }

      return originalMethod.apply(this, args);
    };

    return descriptor;
  };
}

/**
 * Method decorator that requires any of specified permissions
 * @param permissions - Array of permission strings
 * @returns Method decorator function
 *
 * @example
 * class ContentService {
 *   @RequireAnyPermission(['content:write', 'content:admin'])
 *   createContent(user: any, content: any) {
 *     // Create content
 *   }
 * }
 */
export function RequireAnyPermission(permissions: string[]) {
  return function (target: any, propertyKey: string, descriptor: PropertyDescriptor) {
    const originalMethod = descriptor.value;

    descriptor.value = function (...args: any[]) {
      const user = args[0];

      if (!user || !user.userId) {
        throw new Error('Authentication required: User not authenticated');
      }

      if (!decoratorContext.authorizer) {
        throw new Error('Authorizer not initialized. Call initAuthDecorators first');
      }

      if (!decoratorContext.authorizer.userHasAnyPermission(user.userId, permissions)) {
        throw new Error(`Authorization failed: None of the required permissions ${permissions.join(', ')} found`);
      }

      return originalMethod.apply(this, args);
    };

    return descriptor;
  };
}

/**
 * Method decorator that requires all specified permissions
 * @param permissions - Array of permission strings
 * @returns Method decorator function
 *
 * @example
 * class AdminService {
 *   @RequireAllPermissions(['admin:read', 'admin:write', 'audit:read'])
 *   modifyAuditLog(user: any) {
 *     // Modify audit log
 *   }
 * }
 */
export function RequireAllPermissions(permissions: string[]) {
  return function (target: any, propertyKey: string, descriptor: PropertyDescriptor) {
    const originalMethod = descriptor.value;

    descriptor.value = function (...args: any[]) {
      const user = args[0];

      if (!user || !user.userId) {
        throw new Error('Authentication required: User not authenticated');
      }

      if (!decoratorContext.authorizer) {
        throw new Error('Authorizer not initialized. Call initAuthDecorators first');
      }

      if (!decoratorContext.authorizer.userHasAllPermissions(user.userId, permissions)) {
        throw new Error(`Authorization failed: All of the required permissions ${permissions.join(', ')} not found`);
      }

      return originalMethod.apply(this, args);
    };

    return descriptor;
  };
}

/**
 * Method decorator with custom authorization logic
 * @param checkFunction - Function that returns true if authorized, false otherwise
 * @returns Method decorator function
 *
 * @example
 * class PostService {
 *   @CustomAuth((user, ...args) => {
 *     const post = args[0];
 *     return post.authorId === user.userId;
 *   })
 *   editPost(user: any, post: any) {
 *     // Edit post
 *   }
 * }
 */
export function CustomAuth(checkFunction: (user: any, ...args: any[]) => boolean | Promise<boolean>) {
  return function (target: any, propertyKey: string, descriptor: PropertyDescriptor) {
    const originalMethod = descriptor.value;

    descriptor.value = async function (...args: any[]) {
      const user = args[0];

      if (!user || !user.userId) {
        throw new Error('Authentication required: User not authenticated');
      }

      const hasAccess = await checkFunction(user, ...args.slice(1));

      if (!hasAccess) {
        throw new Error('Authorization failed: Custom check failed');
      }

      return originalMethod.apply(this, args);
    };

    return descriptor;
  };
}
