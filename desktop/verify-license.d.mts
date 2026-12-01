import type { LicensePayload, LicenseProduct } from '../shared/license';
export function verifyDesktopLicense(license: string, publicJwk: JsonWebKey, localDeviceId: string, now?: number, product?: LicenseProduct): Readonly<LicensePayload>;
