/** OpenSSH key models and caller options. @module */

import type { EcNamedCurve } from '#micro509/internal/crypto/curve-parameters';
import type { RsaHash, RsaSignatureScheme } from '#micro509/keys/algorithms';
import type { KeyOperationErrorCode } from '#micro509/keys/operation';
import type { ErrorResult, Micro509Error } from '#micro509/result/result';
import type { SshErrorCode } from '#micro509/ssh/wire';

/** SSH public-key type names (RFC 4253 §6.6, RFC 5656 §6.2, RFC 8709 §4) this module reads and writes. */
export type SshKeyType =
	| 'ssh-rsa'
	| 'ssh-ed25519'
	| 'ecdsa-sha2-nistp256'
	| 'ecdsa-sha2-nistp384'
	| 'ecdsa-sha2-nistp521';

/** Algorithm family of an SSH key, discriminated by `kind`. */
export type SshKeyAlgorithm =
	| {
			/** RSA. */
			readonly kind: 'rsa';
			/** Modulus size in bits. */
			readonly modulusBits: number;
	  }
	| {
			/** ECDSA. */
			readonly kind: 'ecdsa';
			/** NIST curve. */
			readonly curve: EcNamedCurve;
	  }
	| {
			/** Ed25519. */
			readonly kind: 'ed25519';
	  };

/** Structured failure payload of the SSH key import functions. */
export interface SshFailure extends Micro509Error<SshErrorCode> {
	/** Always `false` for failures. */
	readonly ok: false;
}

/**
 * Success-or-failure result of the SSH key import functions.
 *
 * `code` is `'malformed'` for structurally invalid input, `'unsupported'` for a
 * valid construct this module does not read (encrypted keys, multi-key files,
 * other key types, RSA below the minimum size, compressed points unless
 * accepted), `'limit_exceeded'` for an implementation bound, and
 * `'key_mismatch'` when the declared key types or the embedded public and
 * private keys disagree. A challenge can fail with `key_type_mismatch` for
 * incompatible parameters or `key_unsuitable` for an unusable key. WebCrypto
 * failures during import, verification or fingerprinting give `provider_failure`.
 * An import with no clear cause gives `backend_rejected`. Invalid caller
 * options give `invalid_options`. No message contains private key material.
 */
export type SshResult<T> =
	| { readonly ok: true; readonly value: T }
	| ErrorResult<SshErrorCode, Record<never, never>, SshFailure>;

/** Policy options of the SSH key import functions. */
export interface SshImportOptions {
	/**
	 * Smallest accepted RSA modulus in bits, an integer from 1 to 16384. Default: `2048`.
	 *
	 * The standards leave key strength to the relying party. RFC 8332 §5.1 calls
	 * 2048 bits prudent; OpenSSH itself accepts 1024.
	 */
	readonly minRsaModulusBits?: number;
	/**
	 * Accept SEC 1 compressed ECDSA points. Default: `false`.
	 *
	 * RFC 5656 §3.1 allows point compression; OpenSSH reads and writes only
	 * uncompressed points.
	 */
	readonly acceptCompressedEcPoints?: boolean;
	/**
	 * WebCrypto parameters of an imported RSA key. Default: PKCS#1 v1.5 with
	 * SHA-256. These choose how the `CryptoKey` signs; they do not change the
	 * `ssh-rsa` key encoding.
	 */
	readonly rsa?: {
		/** Signature padding scheme. */
		readonly scheme?: RsaSignatureScheme;
		/** Signature hash. */
		readonly hash?: RsaHash;
	};
}

/** Public key read from an OpenSSH public-key line. */
export interface ImportedSshPublicKey {
	/** SSH key type name. */
	readonly keyType: SshKeyType;
	/** Algorithm family and size. */
	readonly algorithm: SshKeyAlgorithm;
	/** Extractable WebCrypto key with `verify` usage. */
	readonly publicKey: CryptoKey;
	/** The line's trailing comment; empty when absent. */
	readonly comment: string;
	/** `SHA256:` fingerprint of the public-key blob. */
	readonly fingerprint: string;
}

/** Key pair read from an `openssh-key-v1` private-key file. */
export interface ImportedOpenSshPrivateKey extends ImportedSshPublicKey {
	/** Extractable WebCrypto private key with `sign` usage. */
	readonly privateKey: CryptoKey;
}

/** Options of {@linkcode exportSshPublicKey} and {@linkcode exportOpenSshPrivateKey}. */
export interface SshExportOptions {
	/** Comment to attach, at most 8192 UTF-8 bytes. Must be well-formed Unicode without CR, LF or NUL. Default: empty. */
	readonly comment?: string;
}

/** Machine-readable failure reason of the SSH key export functions. */
export type SshExportErrorCode =
	| 'invalid_key'
	| 'unsupported_algorithm'
	| 'not_extractable'
	| 'invalid_comment'
	| Extract<KeyOperationErrorCode, 'provider_failure'>;

export type SshPublicMaterial =
	| { readonly kind: 'rsa'; readonly e: Uint8Array; readonly n: Uint8Array }
	| {
			readonly kind: 'ecdsa';
			readonly curve: EcNamedCurve;
			readonly x: Uint8Array;
			readonly y: Uint8Array;
	  }
	| { readonly kind: 'ed25519'; readonly x: Uint8Array };

export type SshPrivateMaterial =
	| {
			readonly kind: 'rsa';
			readonly pub: Extract<SshPublicMaterial, { kind: 'rsa' }>;
			readonly d: Uint8Array;
			readonly p: Uint8Array;
			readonly q: Uint8Array;
			readonly iqmp: Uint8Array;
	  }
	| {
			readonly kind: 'ecdsa';
			readonly pub: Extract<SshPublicMaterial, { kind: 'ecdsa' }>;
			readonly d: Uint8Array;
	  }
	| {
			readonly kind: 'ed25519';
			readonly pub: Extract<SshPublicMaterial, { kind: 'ed25519' }>;
			readonly seed: Uint8Array;
	  };

export interface ResolvedImportOptions {
	readonly minRsaModulusBits: number;
	readonly acceptCompressedEcPoints: boolean;
	readonly rsaScheme: RsaSignatureScheme;
	readonly rsaHash: RsaHash;
}
