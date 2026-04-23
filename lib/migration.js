import { OTPAuth, O_ALGOS } from "./url.js";
import PBM from "./proto/otpauth_migrate.cjs";
import { Base64 } from '@lumjs/encode/base';

const lock = Object.freeze;
export const { MigrationPayload } = PBM;
export const OTPM = 'otpauth-migration://';
const DATA = 'data';
const HOST = 'offline';
export const PREFIX = OTPM+HOST+`?${DATA}=`;
const VER = 2;
const DS = 10;

export const OTP_OPTS =
lock({
  algorithm: lock([
    null,
    ...O_ALGOS,
  ]),
  digits: lock([
    null,
    6,
    8,
  ]),
  type: lock([
    null,
    'hotp',
    'totp',
  ]),
})

/**
 * A class for parsing and generating otpauth-migration:// URLs.
 */
export class OTPAuthMigration {
  /**
   * Create an OTPAuthMigration instance.
   * 
   * @param {(string|object)} spec - The specification.
   * 
   * If this is a string or a URL instance, it will be passed to parseUrl() 
   * to convert it into a payload message object. Otherwise it should be
   * either a MigrationPayload instance, or an object with the same properties
   * that a MigrationPayload instance would have.
   * 
   * @param {object} [opts] Options.
   * 
   * Passed to parseUrl(), as well as the OTPAuth constructor when building
   * instances for each item in the migration data. 
   */
  constructor(spec, opts={}) {

    if (typeof spec === 'string' || spec instanceof URL) {
      spec = this.constructor.parseUrl(spec, opts);
    }

    this.options = opts;
    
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
          item = new OTPAuth(item, opts);
        }
        this.items.push(item);
      }
    }
  }

  /**
   * Encode our data into an otpauth-migration:// URL string.
   * @returns {string}
   */
  get uri() {
    if (!this.items.length > 0) {
      throw new RangeError('no items to encode');
    }

    let spec = this.spec;
    let isInit = (spec instanceof MigrationPayload
      && Array.isArray(spec.otpParameters)
      && spec.otpParameters.length === this.items.length);

    if (!isInit) {
      let otps = spec.otpParameters = [];
      for (let item of this.items) {
        let params = Object.assign({}, item.spec);
        for (let opt in OTP_OPTS) {
          let val = params[opt];
          if (val) {
            let code = OTP_OPTS[opt].indexOf(val);
            if (code !== -1) { // use the enum code value
              params[opt] = code;
            }
            else { // use the default
              delete params[opt];
            }
          }
        }
        otps.push(params);
      }
    }

    let bindata = MigrationPayload.encode(spec).finish();
    bindata = new Uint8Array(bindata);

    let b64data = Base64.fromBytes(bindata);
    return PREFIX+b64data;
  }

  /**
   * Encode our data into an otpauth-migration:// URL object.
   * @returns {URL}
   */
  get url() {
    return new URL(this.uri);
  }

  /**
   * Decode an otpauth-migration:// URL into a message object.
   * @param {(string|URL)} url - URL to decode.
   * @param {object} [opts] Options.
   * @param {boolean} [opts.strict] A default value for `strict*` options.
   * @param {boolean} [opts.strictUrl=true] Strict URL schema handling?
   * @returns {MigrationPayload}
   */
  static parseUrl(url, opts={}) {
    let strict = opts.strictUrl ?? opts.strict ?? true;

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
   * (This is a low-level method meant to be used as part of parseUrl())
   * @param {(string|Uint8Array)} b64data - The data parameter value.
   * @returns {MigrationPayload}
   */
  static parseUrlData(b64data) {
    if (typeof b64data === 'string') {
      b64data = Base64.toBytes(b64data);
    }
    else if (!(b64data instanceof Uint8Array)) {
      console.error({b64data});
      throw new TypeError('invalid base64 data');
    }

    return MigrationPayload.decode(b64data);
  }

}

/**
 * Build a set of OTPAuthMigration instances for selected OTPAuth instances.
 * 
 * @param {OTPAuth[]} auths - Auth data instances to be included.
 * @param {object} [opts] Options.
 * @param {(number|function)} [opts.id] Optional batch id.
 * 
 * If specified this will be set on every OTPAuthMigration instance.
 * 
 * If this is a function, it will be passed the working spec for
 * each instance being generated and must return the id integer to use.
 * 
 * @param {number} [opts.size=10] Max number of items in an instance.
 * 
 * To keep the URL data a reasonable size that will fit into a QR code,
 * each OTPAuthMigration instance should have a maximum number of data items.
 * The default of `10` seems to be what Google Authenticator uses.
 * 
 * @returns {OTPAuthMigration[]}
 */
export function migrateBatch(auths, opts={}) {
  if (!Array.isArray(auths)) {
    throw new TypeError('invalid auths array');
  }

  let res = [];

  /** @type {?function} */
  let getId = null;
  if (typeof opts.id === 'number') {
    getId = () => opts.id;
  }
  else if (typeof opts.id === 'function') {
    getId = opts.id;
  }

  let max = opts.size ? parseInt(opts.size, 10) : DS;
  if (Number.isNaN(max) || max < 1) max = DS;

  let batchSize = Math.ceil(auths.length / max);

  while (res.length < batchSize) {
    let batchIndex = res.length;
    let spec = {
      batchIndex,
      batchSize,
      version: VER,
    }

    let start = max * batchIndex;
    let end = start + max;

    spec.otpParameters = auths.slice(start, end);

    if (getId) {
      spec.batchId = getId.call(opts, spec);
    }

    res.push(new OTPAuthMigration(spec, opts));
  }

  return res;
}
