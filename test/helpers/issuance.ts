import { generateKeyPair } from '#micro509/keys';
import type {
	BasicConstraints,
	NameConstraints,
	ParsedCertificate,
	SubjectAltName,
} from '#micro509/x509';
import { createCertificate, createSelfSignedCertificate } from '#micro509/x509';

export interface IssueChainOptions {
	/**
	 * Validity window shared by the root, intermediate, and leaf unless a leaf
	 * specific window is supplied. Useful for tests with a fixed verification time.
	 */
	readonly validity?: {
		readonly notBefore: Date;
		readonly notAfter: Date;
	};
	readonly rootExtensions?: {
		readonly basicConstraints: BasicConstraints;
		readonly nameConstraints?: NameConstraints;
		readonly subjectAltNames?: readonly SubjectAltName[];
		readonly keyUsage: readonly ('keyCertSign' | 'cRLSign' | 'digitalSignature')[];
	};
	readonly intermediateExtensions?: {
		readonly basicConstraints: BasicConstraints;
		readonly nameConstraints?: NameConstraints;
		readonly subjectAltNames?: readonly SubjectAltName[];
		readonly keyUsage: readonly ('keyCertSign' | 'cRLSign' | 'digitalSignature')[];
	};
	readonly leafValidity?: {
		readonly notBefore: Date;
		readonly notAfter: Date;
	};
	readonly leafSubjectAltNames?: readonly {
		readonly type: 'dns' | 'ip' | 'uri' | 'srv';
		readonly value: string;
	}[];
	readonly leafIssuerCertificate?: string | Uint8Array | ParsedCertificate;
	readonly leafSignerPrivateKey?: CryptoKey;
}

export async function issueChain(options: IssueChainOptions = {}) {
	const root = await createSelfSignedCertificate({
		subject: { commonName: 'Verify Root CA' },
		...(options.validity !== undefined ? { validity: options.validity } : {}),
		extensions: options.rootExtensions ?? {
			basicConstraints: { ca: true, pathLength: 1 },
			keyUsage: ['keyCertSign', 'cRLSign'],
		},
	});
	const intermediateKeys = await generateKeyPair();
	const intermediate = await createCertificate({
		issuer: { commonName: 'Verify Root CA' },
		subject: { commonName: 'Verify Intermediate CA' },
		publicKey: intermediateKeys.publicKey,
		signerPrivateKey: root.keyPair.privateKey,
		issuerCertificate: root.certificate.der,
		...(options.validity !== undefined ? { validity: options.validity } : {}),
		extensions: options.intermediateExtensions ?? {
			basicConstraints: { ca: true, pathLength: 0 },
			keyUsage: ['keyCertSign', 'cRLSign'],
		},
	});
	const leafKeys = await generateKeyPair();
	const leafInput = {
		issuer: { commonName: 'Verify Intermediate CA' },
		subject: { commonName: 'verify.example' },
		publicKey: leafKeys.publicKey,
		signerPrivateKey: options.leafSignerPrivateKey ?? intermediateKeys.privateKey,
		issuerCertificate: options.leafIssuerCertificate ?? intermediate.der,
		...(options.leafValidity !== undefined
			? { validity: options.leafValidity }
			: options.validity !== undefined
				? { validity: options.validity }
				: {}),
		extensions: {
			keyUsage: ['digitalSignature'],
			extendedKeyUsage: ['serverAuth'],
			subjectAltNames: options.leafSubjectAltNames ?? [{ type: 'dns', value: 'verify.example' }],
		},
	} satisfies Parameters<typeof createCertificate>[0];
	const leaf = await createCertificate(leafInput);
	return { root, intermediate, intermediateKeys, leaf, leafKeys };
}
