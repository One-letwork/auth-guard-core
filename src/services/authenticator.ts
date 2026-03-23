import * as jwt from 'jsonwebtoken';
import * as bcrypt from 'bcryptjs';

/**
 * Options for JWT token signing
 */
export interface SignOptions {
  expiresIn?: string | number;
  issuer?: string;
  audience?: string;
  subject?: string;
}

/**
 * Decoded JWT token payload
 */
export interface DecodedToken {
  userId: string;
  email?: string;
  roles?: string[];
  permissions?: string[];
  iat: number;
  exp: number;
  [key: string]: any;
}

/**
 * JWTAuthenticator class for handling authentication operations
 * Manages JWT token generation, validation, and password operations
 */
export class JWTAuthenticator {
  private secret: string;
  private refreshSecret: string;

  /**
   * Initialize the JWTAuthenticator
   * @param secret - Secret key for signing access tokens
   * @param refreshSecret - Secret key for signing refresh tokens
   */
  constructor(secret: string, refreshSecret: string) {
    if (!secret || !refreshSecret) {
      throw new Error('Secret keys are required for JWTAuthenticator');
    }
    this.secret = secret;
    this.refreshSecret = refreshSecret;
  }

  /**
   * Sign a JWT token with the provided payload
   * @param payload - Data to include in the token
   * @param opts - Signing options
   * @returns Generated JWT token
   * @throws Error if signing fails
   * @example
   * const token = authenticator.sign({ userId: '123', email: 'user@example.com' }, { expiresIn: '1h' });
   */
  public sign(payload: Record<string, any>, opts?: SignOptions): string {
    try {
      const options: jwt.SignOptions = {
        expiresIn: opts?.expiresIn || '1h',
        issuer: opts?.issuer,
        audience: opts?.audience,
        subject: opts?.subject,
      };

      // Remove undefined values
      Object.keys(options).forEach(key => options[key] === undefined && delete options[key]);

      return jwt.sign(payload, this.secret, options);
    } catch (error) {
      throw new Error(`Failed to sign token: ${(error as Error).message}`);
    }
  }

  /**
   * Verify and decode a JWT token
   * @param token - JWT token to verify
   * @returns Decoded token payload
   * @throws Error if verification fails
   * @example
   * const decoded = authenticator.verify(token);
   * console.log(decoded.userId);
   */
  public verify(token: string): DecodedToken {
    try {
      const decoded = jwt.verify(token, this.secret) as DecodedToken;
      return decoded;
    } catch (error) {
      if (error instanceof jwt.TokenExpiredError) {
        throw new Error('Token has expired');
      }
      if (error instanceof jwt.JsonWebTokenError) {
        throw new Error('Invalid token');
      }
      throw new Error(`Token verification failed: ${(error as Error).message}`);
    }
  }

  /**
   * Generate a new access token from a refresh token
   * @param refreshToken - Valid refresh token
   * @returns New access token
   * @throws Error if refresh token is invalid
   * @example
   * const newAccessToken = authenticator.refresh(refreshToken);
   */
  public refresh(refreshToken: string): string {
    try {
      const decoded = jwt.verify(refreshToken, this.refreshSecret) as DecodedToken;

      // Generate new access token with same payload minus exp, iat
      const { exp, iat, ...payload } = decoded;

      return this.sign(payload, { expiresIn: '1h' });
    } catch (error) {
      if (error instanceof jwt.TokenExpiredError) {
        throw new Error('Refresh token has expired');
      }
      throw new Error('Invalid refresh token');
    }
  }

  /**
   * Create a refresh token for a user
   * @param payload - Data to include in the refresh token
   * @param expiresIn - Expiration time (default: 7 days)
   * @returns Generated refresh token
   * @throws Error if signing fails
   * @example
   * const refreshToken = authenticator.createRefreshToken({ userId: '123' }, '7d');
   */
  public createRefreshToken(payload: Record<string, any>, expiresIn: string = '7d'): string {
    try {
      return jwt.sign(payload, this.refreshSecret, { expiresIn });
    } catch (error) {
      throw new Error(`Failed to create refresh token: ${(error as Error).message}`);
    }
  }

  /**
   * Hash a plaintext password using bcrypt
   * @param password - Plaintext password to hash
   * @param rounds - Number of bcrypt rounds (default: 12)
   * @returns Hashed password
   * @throws Error if hashing fails
   * @example
   * const hashedPassword = authenticator.hashPassword('myPassword123!');
   */
  public async hashPassword(password: string, rounds: number = 12): Promise<string> {
    try {
      if (!password || password.length === 0) {
        throw new Error('Password cannot be empty');
      }
      return await bcrypt.hash(password, rounds);
    } catch (error) {
      throw new Error(`Failed to hash password: ${(error as Error).message}`);
    }
  }

  /**
   * Compare a plaintext password with a bcrypt hash
   * @param plainPassword - Plaintext password to compare
   * @param hashedPassword - Bcrypt hash to compare against
   * @returns True if passwords match, false otherwise
   * @throws Error if comparison fails
   * @example
   * const isMatch = authenticator.comparePassword('myPassword123!', hashedPassword);
   */
  public async comparePassword(plainPassword: string, hashedPassword: string): Promise<boolean> {
    try {
      if (!plainPassword || !hashedPassword) {
        return false;
      }
      return await bcrypt.compare(plainPassword, hashedPassword);
    } catch (error) {
      throw new Error(`Failed to compare passwords: ${(error as Error).message}`);
    }
  }

  /**
   * Decode a token without verification (use with caution)
   * @param token - JWT token to decode
   * @returns Decoded token payload or null if invalid
   * @example
   * const decoded = authenticator.decode(token);
   */
  public decode(token: string): Record<string, any> | null {
    try {
      return jwt.decode(token) as Record<string, any>;
    } catch (error) {
      return null;
    }
  }
}
