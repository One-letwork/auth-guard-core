// src/types/index.ts

export interface JWTPayload {
  userId: string;
  email?: string;
  role?: string;
  permissions?: string[];
  mfaVerified?: boolean;
  iat?: number;
  exp?: number;
}

export interface AuthUser {
  id: string;
  email: string;
  role: string;
  permissions: string[];
  mfaEnabled: boolean;
  isActive: boolean;
}

export interface LoginRequest {
  email: string;
  password: string;
  mfaToken?: string;
}

export interface TokenResponse {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  tokenType: string;
}

export interface RoleDefinition {
  name: string;
  permissions: string[];
  description?: string;
  createdAt?: Date;
}

export interface PermissionCheck {
  role: string;
  permission: string;
  result: boolean;
}

export interface MFASetup {
  secret: string;
  qrCode: string;
  backupCodes: string[];
}

export interface OAuthConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  scope?: string[];
}

export interface OAuthProfile {
  id: string;
  email: string;
  name: string;
  picture?: string;
  provider: string;
}

export interface AuditLog {
  id: string;
  userId: string;
  action: string;
  resource: string;
  timestamp: Date;
  status: 'success' | 'failure';
  details?: Record<string, any>;
}
