/** Failures shared by operations on WebCrypto key handles. @module */

/** Shared reasons a key operation can fail. Each API exposes only the applicable subset. */
export type KeyOperationErrorCode =
	| 'key_mismatch'
	| 'key_type_mismatch'
	| 'key_unsuitable'
	| 'key_not_extractable'
	| 'provider_failure';
