import * as crypto from 'crypto';

/**
 * Generate a secure random refresh token
 * Uses crypto.randomBytes for secure random generation
 *
 * @param length - Length of token in bytes (default: 32)
 * @returns Hex-encoded random token
 *
 * @example
 * const refreshToken = generateRefreshToken();
 * const customToken = generateRefreshToken(64);
 */
export function generateRefreshToken(length: number = 32): string {
  try {
    return crypto.randomBytes(length).toString('hex');
  } catch (error) {
    throw new Error(`Failed to generate refresh token: ${(error as Error).message}`);
  }
}

/**
 * Generate a verification/confirmation token
 * Useful for email verification, password reset, etc.
 *
 * @param length - Length of token in bytes (default: 32)
 * @returns Hex-encoded random token
 *
 * @example
 * const verificationToken = generateVerificationToken();
 */
export function generateVerificationToken(length: number = 32): string {
  return generateRefreshToken(length);
}

/**
 * Encode data to Base64 string
 * @param data - Data to encode (string or object)
 * @returns Base64-encoded string
 * @throws Error if encoding fails
 *
 * @example
 * const encoded = encodeToken({ userId: '123', email: 'user@example.com' });
 * const encodedString = encodeToken('Hello, World!');
 */
export function encodeToken(data: string | Record<string, any>): string {
  try {
    const stringData = typeof data === 'string' ? data : JSON.stringify(data);
    return Buffer.from(stringData).toString('base64');
  } catch (error) {
    throw new Error(`Failed to encode token: ${(error as Error).message}`);
  }
}

/**
 * Decode Base64 token to string or object
 * @param token - Base64-encoded token
 * @param parseJson - If true, parse result as JSON (default: false)
 * @returns Decoded string or parsed object
 * @throws Error if decoding fails
 *
 * @example
 * const decoded = decodeToken(encodedToken);
 * const decodedObject = decodeToken(encodedToken, true);
 */
export function decodeToken(token: string, parseJson: boolean = false): string | Record<string, any> {
  try {
    const decoded = Buffer.from(token, 'base64').toString('utf-8');

    if (parseJson) {
      return JSON.parse(decoded);
    }

    return decoded;
  } catch (error) {
    throw new Error(`Failed to decode token: ${(error as Error).message}`);
  }
}

/**
 * Create a salted hash of a token
 * Useful for storing token hashes instead of plain tokens
 *
 * @param token - Token to hash
 * @param algorithm - Hash algorithm (default: 'sha256')
 * @returns Hex-encoded hash
 *
 * @example
 * const tokenHash = hashToken(refreshToken);
 * // Store tokenHash in database instead of plain token
 */
export function hashToken(token: string, algorithm: string = 'sha256'): string {
  try {
    return crypto.createHash(algorithm).update(token).digest('hex');
  } catch (error) {
    throw new Error(`Failed to hash token: ${(error as Error).message}`);
  }
}

/**
 * Verify a token against its hash
 * @param token - Token to verify
 * @param hash - Hash to verify against
 * @param algorithm - Hash algorithm (default: 'sha256')
 * @returns True if token matches hash, false otherwise
 *
 * @example
 * const isValid = verifyTokenHash(refreshToken, storedHash);
 */
export function verifyTokenHash(token: string, hash: string, algorithm: string = 'sha256'): boolean {
  try {
    const computed = hashToken(token, algorithm);
    return computed === hash;
  } catch (error) {
    return false;
  }
}

/**
 * Create a token with expiration timestamp
 * @param data - Data to encode
 * @param expiresInMs - Expiration time in milliseconds
 * @returns Object with token and expiration time
 *
 * @example
 * const { token, expiresAt } = createExpiringToken({ userId: '123' }, 60 * 60 * 1000);
 */
export function createExpiringToken(
  data: string | Record<string, any>,
  expiresInMs: number
): { token: string; expiresAt: number } {
  const expiresAt = Date.now() + expiresInMs;
  const tokenData =
    typeof data === 'string'
      ? { data, expiresAt }
      : { ...data, expiresAt };

  return {
    token: encodeToken(tokenData),
    expiresAt,
  };
}

/**
 * Verify an expiring token
 * @param token - Token to verify
 * @returns Parsed token data or null if expired/invalid
 *
 * @example
 * const data = verifyExpiringToken(token);
 * if (data && data.expiresAt > Date.now()) {
 *   // Token is valid and not expired
 * }
 */
export function verifyExpiringToken(token: string): Record<string, any> | null {
  try {
    const decoded = decodeToken(token, true) as Record<string, any>;

    if (!decoded.expiresAt || decoded.expiresAt < Date.now()) {
      return null;
    }

    return decoded;
  } catch (error) {
    return null;
  }
}

/**
 * Generate a secure token using HMAC
 * @param data - Data to sign
 * @param secret - Secret key
 * @param algorithm - Hash algorithm (default: 'sha256')
 * @returns Hex-encoded HMAC
 *
 * @example
 * const token = generateHMACToken({ userId: '123' }, 'secret-key');
 */
export function generateHMACToken(
  data: string | Record<string, any>,
  secret: string,
  algorithm: string = 'sha256'
): string {
  try {
    const stringData = typeof data === 'string' ? data : JSON.stringify(data);
    return crypto
      .createHmac(algorithm, secret)
      .update(stringData)
      .digest('hex');
  } catch (error) {
    throw new Error(`Failed to generate HMAC token: ${(error as Error).message}`);
  }
}

/**
 * Verify an HMAC token
 * @param data - Original data
 * @param token - HMAC token to verify
 * @param secret - Secret key
 * @param algorithm - Hash algorithm (default: 'sha256')
 * @returns True if token is valid
 *
 * @example
 * const isValid = verifyHMACToken({ userId: '123' }, token, 'secret-key');
 */
export function verifyHMACToken(
  data: string | Record<string, any>,
  token: string,
  secret: string,
  algorithm: string = 'sha256'
): boolean {
  try {
    const computed = generateHMACToken(data, secret, algorithm);
    // Use timing-safe comparison to prevent timing attacks
    return crypto.timingSafeEqual(Buffer.from(computed), Buffer.from(token));
  } catch (error) {
    return false;
  }
}
