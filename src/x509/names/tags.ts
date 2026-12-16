/** RFC 5280 §4.2.1.6 GeneralName alternatives. @module */

/** The semantic CHOICE name indexes both the ASN.1 number and the complete DER identifier. */
export const GENERAL_NAME_TAGS = {
	otherName: { tagNumber: 0, wireTag: 0xa0 },
	email: { tagNumber: 1, wireTag: 0x81 },
	dns: { tagNumber: 2, wireTag: 0x82 },
	x400Address: { tagNumber: 3, wireTag: 0xa3 },
	directoryName: { tagNumber: 4, wireTag: 0xa4 },
	ediPartyName: { tagNumber: 5, wireTag: 0xa5 },
	uri: { tagNumber: 6, wireTag: 0x86 },
	ip: { tagNumber: 7, wireTag: 0x87 },
	registeredID: { tagNumber: 8, wireTag: 0x88 },
} as const;
for (const tags of Object.values(GENERAL_NAME_TAGS)) Object.freeze(tags);
Object.freeze(GENERAL_NAME_TAGS);

/** GeneralName alternative before OID-specific otherName decoding. */
export type GeneralNameType = keyof typeof GENERAL_NAME_TAGS;
/** ASN.1 context number, for example 2 for dNSName [2]. */
export type GeneralNameTagNumber = (typeof GENERAL_NAME_TAGS)[GeneralNameType]['tagNumber'];
/** Complete DER identifier octet, for example 0x82 for dNSName. */
export type GeneralNameWireTag = (typeof GENERAL_NAME_TAGS)[GeneralNameType]['wireTag'];

function indexTags<T extends string>(
	definitions: Record<T, { readonly tagNumber: number; readonly wireTag: number }>,
) {
	const byNumber = new Map<number, T>();
	const byWireTag = new Map<number, T>();
	for (const type in definitions) {
		if (!Object.hasOwn(definitions, type)) continue;
		const { tagNumber, wireTag } = definitions[type];
		byNumber.set(tagNumber, type);
		byWireTag.set(wireTag, type);
	}
	return { byNumber, byWireTag };
}

const { byNumber, byWireTag } = indexTags(GENERAL_NAME_TAGS);

/** Look up the GeneralName alternative for an ASN.1 context number (0–8). */
export function generalNameTypeByTagNumber(tagNumber: number): GeneralNameType | undefined {
	return byNumber.get(tagNumber);
}

/** Look up a complete identifier octet. Rejects the wrong class or constructed bit. */
export function generalNameTypeByWireTag(wireTag: number): GeneralNameType | undefined {
	return byWireTag.get(wireTag);
}
