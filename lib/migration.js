import { OTPAuth, O_ALGOS } from "./url.js";
import PBM from "./proto/otpauth_migrate.cjs";
import { Base64 } from '@lumjs/encode/base';

export const { MigrationPayload } = PBM;
export const OTPM = 'otpauth-migration://';
const DATA = 'data';

export const OTP_OPTS =
{
  algorithm: [
    null,
    ...O_ALGOS,
  ],
  digits: [
    null,
    6,
    8,
  ],
  type: [
    null,
    'hotp',
    'totp',
  ],
}

/**
 * A class for parsing and generating otpauth-migration:// URLs and QR codes.
 */
export class OTPAuthMigration {
  /**
   * Create an OTPAuthMigration instance.
   * 
   * @param {(string|object)} spec - The specification.
   * 
   * If this is a string, it will be passed to parseUrl() to convert it into
   * a payload message object which has all the required properties.
   * 
   * @param {object} [opts] Options.
   */
  constructor(spec, opts) {

    if (typeof spec === 'string') {
      spec = this.constructor.parseUrl(spec, opts);
    }
    
    /**
     * The spec object.
     * @type {object}
     */
    this.spec = spec;

    /**
     * The OTP Auth data items being exported.
     * @type {OTPAuth[]}
     */
    this.items = [];

    if (Array.isArray(spec.otpParameters)) {
      for (let item of spec.otpParameters) {
        if (!(item instanceof OTPAuth)) {
          item = Object.assign({}, item);
          for (let opt in OTP_OPTS) {
            if (typeof item[opt] === 'number') {
              item[opt] = OTP_OPTS[opt][item[opt]];
            }
          }
          item = new OTPAuth(item);
        }
        this.items.push(item);
      }
    }
  }

  /**
   * Decode an otpauth-migration:// URL into a message object.
   * @param {string} url - URL to decode.
   * @param {object} [opts] Options.
   * @param {boolean} [opts.strict=true] Strict URL schema handling?
   * @returns {MigrationPayload}
   */
  static parseUrl(url, opts={}) {
    let strict = opts.strict ?? true;

    if (typeof url === 'string') {
      url = new URL(url);
    }
    else if (!(url instanceof URL)) {
      console.error({url});
      throw new TypeError('invalid url value');
    }

    if (strict && url.protocol !== OTPM.substring(0, OTPM.length-2)) {
      throw new RangeError("invalid url type: "+url.protocol);
    }

    let b64data = url.searchParams.get(DATA);

    if (!b64data) {
      throw new RangeError("url missing 'data' parameter");
    }

    return this.parseUrlData(b64data, opts);
  }

  /**
   * Decode the 'body' param from an otpauth-migration:// URL.
   * @param {string} b64data - The data parameter value.
   * @param {object} [opts] Options.
   * @returns {MigrationPayload}
   */
  static parseUrlData(b64data, opts={}) {
    if (typeof b64data !== 'string') {
      console.error({b64data});
      throw new TypeError('invalid base64 data');
    }

    let bindata = Base64.toBytes(b64data);
    return MigrationPayload.decode(bindata);
  }

}
