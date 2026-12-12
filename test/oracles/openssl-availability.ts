/** Probe OpenSSL only for the suites that use its results. @module */

import { isCi } from '#test/helpers';
import { probeOpenSsl } from '#test/oracles/openssl';

export const openSslAvailable = await probeOpenSsl();

export const differentialEnabled = isCi ? Bun.env.DIFFERENTIAL_OPENSSL === '1' : true;
