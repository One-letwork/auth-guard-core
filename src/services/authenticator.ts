// src/services/authenticator.ts
import * as jwt from 'jsonwebtoken';
import * as bcrypt from 'bcryptjs';
import type { JWTPayload, TokenResponse } from '../types/index';

/**
 * JWT-based authenticator for signing, verifying, and refreshing tokens
 */
export class JWTAuthenticator {
  private secret: string;
  private expiresIn: string;
  private refreshTokenExpiry: string;
  private bcryptRounds = 12;

  constructor(options: {
    secret: string;
    expiresIn?: string;
    refreshTokenExpiry?: string;
  }) {
    this.secret = options.secret;
    this.expiresIn = options.expiresIn || '24h';
    this.refreshTokenExpiry = options.refreshTokenExpiry || '7d';
  }

  /**
   * Sign JWT token
   */
  sign(payload: JWTPayload, opts?: { expiresIn?: string }): string {
    const expiresIn = opts?.expiresIn || this.expiresIn;
    return jwt.sign(payload, this.secret, { expiresIn });
  }

  /**
   * Verify and decode JWT token
   */
  verify(token: string): JWTPayload {
    try {
      return jwt.verify(token, this.secret) as JWTPayload;
    } catch (error) {
      if (error instanceof jwt.TokenExpiredError) {
        throw new Error('Token expired');
      }
      throw new Error('Invalid token');
    }
  }

  /**
   * Generate a new access token from a refresh token
   */
  refresh(refreshToken: string, payload: Omit<JWTPayload, 'iat' | 'exp'>): string {
    // In production, verify refreshToken against database
    return this.sign(payload, { expiresIn: this.expiresIn });
  }

  /**
   * Generate a refresh token
   */
  generateRefreshToken(): string {
    return jwt.sign(
      { type: 'refresh', iat: Date.now() },
      this.secret,
      { expiresIn: this.refreshTokenExpiry }
    );
  }

  /**
   * Hash password with bcrypt
   */
  hashPassword(password: string): string {
    return bcrypt.hashSync(password, this.bcryptRounds);
  }

  /**
   * Compare plaintext password with hashed password
   */
  comparePassword(password: string, hash: string): boolean {
    return bcrypt.compareSync(password, hash);
  }

  /**
   * Validate password strength
   */
  validatePasswordStrength(password: string): { valid: boolean; errors: string[] } {
    const errors: string[] = [];

    if (password.length < 8) errors.push('Password must be at least 8 characters');
    if (!/[A-Z]/.test(password)) errors.push('Password must contain uppercase letter');
    if (!/[a-z]/.test(password)) errors.push('Password must contain lowercase letter');
    if (!/[0-9]/.test(password)) errors.push('Password must contain number');
    if (!/[!@#$%^&*(),.?":{}|<>]/.test(password)) errors.push('Password must contain special character');

    return {
      valid: errors.length === 0,
      errors
    };
  }

  /**
   * Decode token without verification (for debugging)
   */
  decode(token: string): JWTPayload | null {
    try {
      return jwt.decode(token) as JWTPayload;
    } catch {
      return null;
    }
  }
}
