import * as bcrypt from 'bcryptjs';

/**
 * Password validation result
 */
export interface PasswordValidationResult {
  isValid: boolean;
  errors: string[];
}

/**
 * Password validation configuration
 */
export interface PasswordValidationConfig {
  minLength?: number;
  maxLength?: number;
  requireUppercase?: boolean;
  requireLowercase?: boolean;
  requireNumbers?: boolean;
  requireSpecialChars?: boolean;
  specialCharsPattern?: RegExp;
}

/**
 * Validates password strength
 * Default requirements:
 * - Minimum 8 characters
 * - At least one uppercase letter
 * - At least one lowercase letter
 * - At least one number
 * - At least one special character
 *
 * @param password - Password to validate
 * @param config - Custom validation configuration
 * @returns PasswordValidationResult with validation status and errors
 *
 * @example
 * const result = validateStrength('MyP@ssw0rd');
 * if (!result.isValid) {
 *   console.log(result.errors);
 * }
 */
export function validateStrength(
  password: string,
  config?: PasswordValidationConfig
): PasswordValidationResult {
  const errors: string[] = [];

  const minLength = config?.minLength ?? 8;
  const maxLength = config?.maxLength ?? 128;
  const requireUppercase = config?.requireUppercase ?? true;
  const requireLowercase = config?.requireLowercase ?? true;
  const requireNumbers = config?.requireNumbers ?? true;
  const requireSpecialChars = config?.requireSpecialChars ?? true;
  const specialCharsPattern = config?.specialCharsPattern ?? /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/;

  // Check for empty password
  if (!password || password.length === 0) {
    errors.push('Password cannot be empty');
    return { isValid: false, errors };
  }

  // Check minimum length
  if (password.length < minLength) {
    errors.push(`Password must be at least ${minLength} characters long`);
  }

  // Check maximum length
  if (password.length > maxLength) {
    errors.push(`Password must not exceed ${maxLength} characters`);
  }

  // Check for uppercase
  if (requireUppercase && !/[A-Z]/.test(password)) {
    errors.push('Password must contain at least one uppercase letter');
  }

  // Check for lowercase
  if (requireLowercase && !/[a-z]/.test(password)) {
    errors.push('Password must contain at least one lowercase letter');
  }

  // Check for numbers
  if (requireNumbers && !/[0-9]/.test(password)) {
    errors.push('Password must contain at least one number');
  }

  // Check for special characters
  if (requireSpecialChars && !specialCharsPattern.test(password)) {
    errors.push('Password must contain at least one special character');
  }

  return {
    isValid: errors.length === 0,
    errors,
  };
}

/**
 * Hash a password using bcrypt
 * @param password - Plaintext password to hash
 * @param rounds - Number of bcrypt rounds (default: 12)
 * @returns Promise that resolves to the hashed password
 * @throws Error if hashing fails
 *
 * @example
 * const hashedPassword = await hashPassword('MyP@ssw0rd');
 */
export async function hashPassword(password: string, rounds: number = 12): Promise<string> {
  try {
    if (!password || password.length === 0) {
      throw new Error('Password cannot be empty');
    }

    if (rounds < 4 || rounds > 31) {
      throw new Error('Rounds must be between 4 and 31');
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
 * @returns Promise that resolves to true if passwords match, false otherwise
 * @throws Error if comparison fails
 *
 * @example
 * const isMatch = await comparePassword('MyP@ssw0rd', hashedPassword);
 * if (isMatch) {
 *   console.log('Password is correct');
 * }
 */
export async function comparePassword(plainPassword: string, hashedPassword: string): Promise<boolean> {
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
 * Check if password needs rehashing (rounds may have changed)
 * @param hash - Bcrypt hash to check
 * @param rounds - Expected number of rounds
 * @returns True if hash was created with fewer rounds than specified
 *
 * @example
 * if (needsRehashing(userPasswordHash, 12)) {
 *   const newHash = await hashPassword(password, 12);
 *   // Update user record with new hash
 * }
 */
export function needsRehashing(hash: string, rounds: number = 12): boolean {
  try {
    // bcrypt hashes start with $2a$, $2b$, $2x$, or $2y$ followed by cost (rounds)
    const match = hash.match(/^\$2[aby]\$(\d+)\$/);
    if (!match) {
      return false;
    }

    const currentRounds = parseInt(match[1], 10);
    return currentRounds < rounds;
  } catch (error) {
    return false;
  }
}

/**
 * Generate a random password that meets strength requirements
 * @param length - Length of password to generate (default: 16)
 * @returns Generated password that meets strength requirements
 *
 * @example
 * const temporaryPassword = generateRandomPassword(16);
 */
export function generateRandomPassword(length: number = 16): string {
  const uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const lowercase = 'abcdefghijklmnopqrstuvwxyz';
  const numbers = '0123456789';
  const specialChars = '!@#$%^&*()_+-=[]{};\':"|,./<>?';

  const allChars = uppercase + lowercase + numbers + specialChars;

  if (length < 8) {
    throw new Error('Password length must be at least 8 characters');
  }

  let password = '';

  // Ensure at least one character from each category
  password += uppercase[Math.floor(Math.random() * uppercase.length)];
  password += lowercase[Math.floor(Math.random() * lowercase.length)];
  password += numbers[Math.floor(Math.random() * numbers.length)];
  password += specialChars[Math.floor(Math.random() * specialChars.length)];

  // Fill the rest randomly
  for (let i = password.length; i < length; i++) {
    password += allChars[Math.floor(Math.random() * allChars.length)];
  }

  // Shuffle the password
  return password
    .split('')
    .sort(() => Math.random() - 0.5)
    .join('');
}
