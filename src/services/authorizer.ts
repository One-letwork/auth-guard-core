/**
 * Role definition with associated permissions
 */
export interface Role {
  name: string;
  permissions: Set<string>;
}

/**
 * User role assignment
 */
export interface UserRole {
  userId: string;
  roleNames: string[];
}

/**
 * RBACAuthorizer class for role-based access control
 * Manages roles, permissions, and user assignments
 */
export class RBACAuthorizer {
  private roles: Map<string, Role> = new Map();
  private userRoles: Map<string, Set<string>> = new Map();

  /**
   * Create a new role with specified permissions
   * @param name - Name of the role
   * @param permissions - Array of permission strings
   * @returns The created role
   * @throws Error if role already exists
   * @example
   * authorizer.createRole('admin', ['user:read', 'user:write', 'user:delete']);
   * authorizer.createRole('user', ['user:read']);
   */
  public createRole(name: string, permissions: string[] = []): Role {
    if (!name || name.trim().length === 0) {
      throw new Error('Role name cannot be empty');
    }

    if (this.roles.has(name)) {
      throw new Error(`Role "${name}" already exists`);
    }

    const role: Role = {
      name,
      permissions: new Set(permissions),
    };

    this.roles.set(name, role);
    return role;
  }

  /**
   * Assign a role to a user
   * @param userId - ID of the user
   * @param roleName - Name of the role to assign
   * @throws Error if role doesn't exist
   * @example
   * authorizer.assignRole('user123', 'admin');
   */
  public assignRole(userId: string, roleName: string): void {
    if (!userId || userId.trim().length === 0) {
      throw new Error('User ID cannot be empty');
    }

    if (!this.roles.has(roleName)) {
      throw new Error(`Role "${roleName}" does not exist`);
    }

    if (!this.userRoles.has(userId)) {
      this.userRoles.set(userId, new Set());
    }

    this.userRoles.get(userId)!.add(roleName);
  }

  /**
   * Revoke a role from a user
   * @param userId - ID of the user
   * @param roleName - Name of the role to revoke
   * @example
   * authorizer.revokeRole('user123', 'admin');
   */
  public revokeRole(userId: string, roleName: string): void {
    if (this.userRoles.has(userId)) {
      this.userRoles.get(userId)!.delete(roleName);
    }
  }

  /**
   * Check if a role has a specific permission
   * @param roleName - Name of the role to check
   * @param permission - Permission to look for
   * @returns True if role has permission, false otherwise
   * @example
   * if (authorizer.hasPermission('admin', 'user:delete')) {
   *   // Allow action
   * }
   */
  public hasPermission(roleName: string, permission: string): boolean {
    const role = this.roles.get(roleName);
    if (!role) {
      return false;
    }
    return role.permissions.has(permission);
  }

  /**
   * Add a permission to a role
   * @param roleName - Name of the role
   * @param permission - Permission to add
   * @throws Error if role doesn't exist
   * @example
   * authorizer.grantPermission('user', 'user:write');
   */
  public grantPermission(roleName: string, permission: string): void {
    const role = this.roles.get(roleName);
    if (!role) {
      throw new Error(`Role "${roleName}" does not exist`);
    }
    role.permissions.add(permission);
  }

  /**
   * Remove a permission from a role
   * @param roleName - Name of the role
   * @param permission - Permission to remove
   * @throws Error if role doesn't exist
   * @example
   * authorizer.revokePermission('user', 'user:write');
   */
  public revokePermission(roleName: string, permission: string): void {
    const role = this.roles.get(roleName);
    if (!role) {
      throw new Error(`Role "${roleName}" does not exist`);
    }
    role.permissions.delete(permission);
  }

  /**
   * Get all permissions for a user based on their roles
   * @param userId - ID of the user
   * @returns Array of all permissions the user has
   * @example
   * const permissions = authorizer.getUserPermissions('user123');
   */
  public getUserPermissions(userId: string): string[] {
    const permissions = new Set<string>();
    const userRoleNames = this.userRoles.get(userId);

    if (!userRoleNames) {
      return [];
    }

    userRoleNames.forEach(roleName => {
      const role = this.roles.get(roleName);
      if (role) {
        role.permissions.forEach(permission => permissions.add(permission));
      }
    });

    return Array.from(permissions);
  }

  /**
   * Check if a user has a specific permission
   * @param userId - ID of the user
   * @param permission - Permission to check
   * @returns True if user has permission, false otherwise
   * @example
   * if (authorizer.userHasPermission('user123', 'user:delete')) {
   *   // Allow action
   * }
   */
  public userHasPermission(userId: string, permission: string): boolean {
    const userRoleNames = this.userRoles.get(userId);
    if (!userRoleNames) {
      return false;
    }

    for (const roleName of userRoleNames) {
      if (this.hasPermission(roleName, permission)) {
        return true;
      }
    }

    return false;
  }

  /**
   * Check if user has any of the required permissions
   * @param userId - ID of the user
   * @param permissions - Array of permissions to check
   * @returns True if user has at least one permission, false otherwise
   * @example
   * if (authorizer.userHasAnyPermission('user123', ['admin', 'moderator'])) {
   *   // Allow action
   * }
   */
  public userHasAnyPermission(userId: string, permissions: string[]): boolean {
    return permissions.some(permission => this.userHasPermission(userId, permission));
  }

  /**
   * Check if user has all required permissions
   * @param userId - ID of the user
   * @param permissions - Array of permissions to check
   * @returns True if user has all permissions, false otherwise
   * @example
   * if (authorizer.userHasAllPermissions('user123', ['user:read', 'user:write'])) {
   *   // Allow action
   * }
   */
  public userHasAllPermissions(userId: string, permissions: string[]): boolean {
    return permissions.every(permission => this.userHasPermission(userId, permission));
  }

  /**
   * Get all roles assigned to a user
   * @param userId - ID of the user
   * @returns Array of role names
   * @example
   * const roles = authorizer.getUserRoles('user123');
   */
  public getUserRoles(userId: string): string[] {
    const roleSet = this.userRoles.get(userId);
    return roleSet ? Array.from(roleSet) : [];
  }

  /**
   * Get role details
   * @param roleName - Name of the role
   * @returns Role object or undefined if not found
   * @example
   * const role = authorizer.getRole('admin');
   */
  public getRole(roleName: string): Role | undefined {
    return this.roles.get(roleName);
  }

  /**
   * Get all available roles
   * @returns Array of all role names
   * @example
   * const allRoles = authorizer.getAllRoles();
   */
  public getAllRoles(): string[] {
    return Array.from(this.roles.keys());
  }

  /**
   * Delete a role
   * @param roleName - Name of the role to delete
   * @throws Error if role doesn't exist
   * @example
   * authorizer.deleteRole('guest');
   */
  public deleteRole(roleName: string): void {
    if (!this.roles.has(roleName)) {
      throw new Error(`Role "${roleName}" does not exist`);
    }

    this.roles.delete(roleName);

    // Remove role from all users
    this.userRoles.forEach(roleSet => {
      roleSet.delete(roleName);
    });
  }
}
