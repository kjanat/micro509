/**
 * Combine configured OCSP responders with URIs from certificate authority information access.
 *
 * @module
 */

import type { RevocationCertificateSource } from '#micro509/revocation/model';
import { normalizeCertificate } from '#micro509/revocation/source';
import type { ParsedCertificate } from '#micro509/x509/certificate/model';

/** Where the OCSP responder URI came from. */
export type OcspResponderSource = 'configured' | 'authorityInfoAccess';

/** PEM or DER bytes of a pre-configured OCSP responder certificate. */
export type ConfiguredOcspResponderCertificate = string | Uint8Array;

/** A manually-configured OCSP responder endpoint. */
export interface ConfiguredOcspResponder {
	/** OCSP responder URI (typically `http://...`). */
	readonly uri: string;
	/** Known responder certificate — skips embedded-certificate discovery. */
	readonly responderCertificate?: ConfiguredOcspResponderCertificate;
}

/** One candidate OCSP responder resolved by {@linkcode resolveOcspResponderCandidates}. */
export interface OcspResponderCandidate {
	/** Whether this candidate came from configuration or the certificate's AIA extension. */
	readonly source: OcspResponderSource;
	/** OCSP responder URI. */
	readonly uri: string;
	/** Pre-known responder certificate, if available. */
	readonly responderCertificate?: ConfiguredOcspResponderCertificate;
}

/** Input for {@linkcode resolveOcspResponderCandidates}. */
export interface ResolveOcspResponderCandidatesInput {
	/** Certificate whose AIA extension will be inspected for OCSP URIs. */
	readonly certificate: RevocationCertificateSource;
	/** Manually-configured responders — checked before AIA-derived ones. */
	readonly configuredResponders?: readonly ConfiguredOcspResponder[];
}

/** Extracts OCSP responder URIs from the certificate's Authority Information Access extension. */
export function getCertificateOcspResponderUris(
	certificate: RevocationCertificateSource,
): readonly string[] {
	let parsedCertificate: ParsedCertificate;
	try {
		parsedCertificate = normalizeCertificate(certificate);
	} catch {
		return [];
	}
	const uris: string[] = [];
	const seen = new Set<string>();
	for (const accessDescription of parsedCertificate.authorityInfoAccess ?? []) {
		if (accessDescription.method !== 'ocsp' || accessDescription.location.type !== 'uri') {
			continue;
		}
		const uri = accessDescription.location.value;
		if (seen.has(uri)) {
			continue;
		}
		seen.add(uri);
		uris.push(uri);
	}
	return uris;
}

/**
 * Merges configured OCSP responders with those discovered from the certificate's
 * AIA extension. Configured responders take priority; duplicates are deduplicated by URI.
 */
export function resolveOcspResponderCandidates(
	input: ResolveOcspResponderCandidatesInput,
): readonly OcspResponderCandidate[] {
	const candidates: OcspResponderCandidate[] = [];
	const configuredByUri = new Map<string, ConfiguredOcspResponder>();
	for (const configuredResponder of input.configuredResponders ?? []) {
		const existing = configuredByUri.get(configuredResponder.uri);
		if (
			existing === undefined ||
			(existing.responderCertificate === undefined &&
				configuredResponder.responderCertificate !== undefined)
		) {
			configuredByUri.set(configuredResponder.uri, configuredResponder);
		}
	}
	const seen = new Set<string>();
	for (const configuredResponder of configuredByUri.values()) {
		seen.add(configuredResponder.uri);
		candidates.push({
			source: 'configured',
			uri: configuredResponder.uri,
			...(configuredResponder.responderCertificate === undefined
				? {}
				: { responderCertificate: configuredResponder.responderCertificate }),
		});
	}
	for (const uri of getCertificateOcspResponderUris(input.certificate)) {
		if (seen.has(uri)) {
			continue;
		}
		seen.add(uri);
		candidates.push({
			source: 'authorityInfoAccess',
			uri,
		});
	}
	return candidates;
}
