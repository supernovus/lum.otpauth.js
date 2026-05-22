import core from '@lumjs/core';
import { HOTP, TOTP, Util } from '@lumjs/encode/otp';
import { Base32 } from '@lumjs/encode/base';

const { delimited } = Util;
const { isTypedArray } = core.types;
const cp = Object.assign;
const lock = Object.freeze;

const HMAC_ALGOS = ['SHA-1', 'SHA-256', 'SHA-512'];

const OTP = 'otpauth://',
  O_TYPES = ['totp', 'hotp'],
  O_ALGOS = lock(HMAC_ALGOS.map(val => val.replace('-', ''))),
  O_SSIZE = [8, 128],
  DEF_SPEC = {
    counter: 0,
    makeSecret: 32,
    type: O_TYPES[0],
  },
  DEF_OPTS = {
    assignGenerated: true,
    autoIssuer: true,
    autoPrefix: true,
    secretCode: {
      spacing: 4,
    },
    splitName: true,
    splitTo: ['issuer', 'prefix'],
  }

const ALGO_MAP = Object.fromEntries(
  O_ALGOS.map((key, index) => [key, HMAC_ALGOS[index]])
);

const TYPE_CLASSES = {
  hotp: HOTP,
  totp: TOTP,
}

const E_SSIZE =
  `makeSecret number MUST be between ${O_SSIZE[0]} and ${O_SSIZE[1]}`;

const E_STYPE = "secret MUST be either a number of a TypedArray";

export { O_ALGOS };

/**
 * A subset of the TypedArray interface specifically for integers.
 * Uint8Array is used as the default implementation in this class.
 * @typedef {(Int8Array|Uint8Array|Int16Array|Uint16Array|Int32Array|Uint32Array)} IntArray
 */

/**
 * One of the OTP classes from the @lumjs/encode package.
 * @typedef {(HOTP|TOTP)} OTPClass
 */

/**
 * A class for generating and parsing otpauth:// URLs.
 * 
 * The Key-Uri-Format was originally defined for Google Authenticator,
 * but has been adopted as the default format for most OTP Auth apps.
 * 
 * https://github.com/google/google-authenticator/wiki/Key-Uri-Format
 * 
 * There are many features of the spec that aren't actually supported in
 * most implementations, but I'm supporting them all in this class anyway.
 *
 */
export class OTPAuth {

  /**
   * Build an OTPAuth instance.
   * 
   * @param {(object|string)} spec - The specification.
   * 
   * If this is a string, it will be used as the `spec.name` parameter;
   * unless it starts with `otpauth://` in which case it will be passed to
   * the parseUrl() static method to convert it into a spec object.
   * 
   * If this is an instance of `URL`, it will be passed to parseUrl() to
   * be converted into the actual spec object.
   * 
   * @param {string} spec.name - The account name for the registration.
   * 
   * You'd usually use the username or some other unique identifier here.
   * This parameter is MANDATORY, an error will be thrown if it is not
   * specified, is not a string, or is an empty string.
   * 
   * @param {?string} [spec.issuer] Issuer of the auth token.
   * 
   * If this is omitted or set to `null` then then the `autoIssuer`
   * and `splitTo` options will determine the value this will be assigned.
   * 
   * @param {?string} [spec.prefix] Prefix to prepend to
   * the account name (separated by a ':' character).
   * 
   * If this is omitted or set to `null` then then the `autoPrefix`
   * and `splitTo` options will determine the value this will be assigned.
   * 
   * @param {string} [spec.type="totp"] The OTP type being registered.
   * 
   * If specified, must be one of: `totp` (default) or `hotp`.
   * 
   * @param {string} [spec.algorithm] Specify the algorithm to use.
   * 
   * If specified, must be one of: `SHA1`, `SHA256`, or `SHA512`.
   * 
   * **NOTE:** This parameter is currently ignored by many if not most
   * existing Authenticator implementations.
   * 
   * @param {number} [spec.digits] Number of digits for OTP codes.
   * 
   * According to the official spec this may only be set to
   * either `6` or `8`. This function does not enforce that in
   * case third-party authenticators have a more extended range.
   * 
   * **NOTE:** This parameter is currently ignored by multiple
   * implementations of the Google Authenticator, including the
   * Android implementation (arguably the most used version).
   * 
   * @param {number} [spec.period] The validity time period for `totp`
   * codes. Not applicable to any other type.
   * 
   * **NOTE:** This parameter is currently ignored by most existing
   * Authenticator implementations (many of which just use a fixed
   * value of `30` seconds).
   * 
   * @param {number} [spec.counter=0] The initial counter value used
   * for `hotp` registrations. Not applicable to any other type.
   * 
   * @param {(string|ArrayBuffer|IntArray)} [spec.secret] Secret key data.
   * 
   * If you already have a secret key generated, you can pass it in the spec.
   * Otherwise a new secret key will be generated.
   * 
   * If you pass an ArrayBuffer or TypedArray, it will be encoded into a
   * Base32 (RFC4648 standard) string which is the format used by the
   * OTPAuth URL specification.
   * 
   * If you pass a string here, it is expected to already be a valid
   * Base32 string.
   * 
   * It may also be set by assigning any of those values to the
   * `secret` accessor property, or the `setSecret()` chainable setter.
   * 
   * If no secret data has been set in any of the supported ways before
   * the `url` accessor properties are accessed, we will _generate_ the
   * secret key data. You will need to use the `secret` accessor property 
   * (which will return a Base32-encoded string) to save it to your database
   * for future authentication validation calls.
   * 
   * If you attempt to call the validate() method without the secret set,
   * an error will be thrown. You cannot validate without a secret key!
   * 
   * @param {(number|IntArray)} [spec.makeSecret=32] Secret generation.
   * 
   * This argument is only ever used when the secret key data is being
   * generated (see spec.secret for details). If it is a number, it will
   * be used as the length for a Uint8Array. If it is a TypedArray, it
   * should be empty but already have a size allocated.
   * 
   * @param {object} [opts] Advanced options.
   * 
   * In addition to the options specific to the instructor, this is also
   * passed to the parseUrl() method if it needs to be called.
   * 
   * @param {boolean} [opts.autoIssuer=true] Auto-set issuer from prefix?
   * 
   * If spec.issuer is not a string but spec.prefix is, set the former to the
   * value of the latter. This is done _after_ opts.splitTo is processed.
   * 
   * @param {boolean} [opts.autoPrefix=true] Auto-set prefix frmo issuer?
   * 
   * If spec.prefix is not a string but spec.issuer is, set the former to the
   * value of the latter. This is done _after_ opts.splitTo is processed.
   * 
   * @param {boolean} [opts.splitName=true] Split the spec.name?
   * 
   * If this is true (the default) and spec.name contains a `:` character,
   * then everything before the first `:` character will be extracted as
   * an issuer/prefix value, and may be assigned to either of those spec
   * properties depending on the opts.splitTo option.
   * 
   * If this is false, spec.name will be used as-is, and several other
   * options dependent on this will have no effect at all.
   * 
   * @param {string[]} [opts.splitTo] How to handle when spec.name has a prefix.
   * 
   * This should normally only contain the strings 'issuer' and 'prefix'.
   * It may contain none, one, or both of them. The order they are listed in
   * is the order of preference for which property will be assigned a prefix
   * found in the spec.name value.
   * 
   * The first property found that does not already have a string value
   * will be assigned the prefix split from the spec.name.
   * 
   * The default value for this option is:
   * 
   * ```js
   * ['issuer', 'prefix']
   * ```
   * 
   * If opts.splitName is false, this option won't be used at all.
   * 
   * @param {boolean} [opts.strict] Set a default for all `strict*` options.
   * @param {boolean} [opts.strictNames=false] Use strict spec.name rules?
   * 
   * According to the specification more than one `:` character is not allowed.
   * In practise though it appears many authenticator apps allow it and simply
   * just use the first one found as the split point for the prefix, leaving
   * any others as part of the name. As such this defaults to false.
   * 
   * This has no affect at all if opts.splitName was set to false.
   * 
   * @throws {TypeError} If any properties of the spec are an invalid type;
   * that includes if spec.name is omitted.
   * @throws {RangeError} If any of the following errors are encountered:
   * - spec.type is a value other than `topt` or `hotp`.
   * - spec.name contains more than one `:` when `strictNames` is true.
   * - spec.name (after splitting optional prefix) is an empty string.
   */
  constructor(spec, opts = {}) {

    if (typeof spec === 'string') {
      if (spec.startsWith(OTP)) {
        spec = this.constructor.parseUrl(spec, opts);
      } else {
        spec = { name: spec };
      }
    }
    else if (spec instanceof URL) {
      spec = this.constructor.parseUrl(spec, opts);
    }

    spec = cp({}, DEF_SPEC, spec);
    opts = cp({}, DEF_OPTS, opts);

    if (typeof spec.name !== 'string') {
      throw new TypeError("spec.name is mandatory and MUST be a string");
    }

    if (typeof spec.type !== 'string'
      || !O_TYPES.includes(spec.type.toLowerCase())) {
      throw new RangeError("spec.type MUST be one of: ".O_TYPES.join(' or '));
    }

    let strictNames = opts.strictNames ?? opts.strict ?? false;

    if (opts.splitName) {
      let pre = null;
      let name, ns = spec.name.trim().split(':');
      if (ns.length === 1) {
        name = ns[0];
      }
      else if (ns.length === 2) {
        pre = ns[0].trim();
        name = ns[1].trim();
      }
      else {
        if (strictNames) {
          throw new RangeError("spec.name MUST NOT contain more than one colon");
        }
        else {
          pre = ns.shift().trim();
          name = ns.join(':').trim();
        }
      }

      if (name === '') {
        throw new RangeError("spec.name MUST NOT be empty");
      }

      spec.name = name;

      if (typeof pre === 'string') {
        for (let to of opts.splitTo) {
          if (typeof spec[to] !== 'string') {
            spec[to] = pre;
            break; // we're done here
          }
        }
      }
    }

    if (opts.autoIssuer
      && typeof spec.issuer !== 'string'
      && typeof spec.prefix === 'string'
    ) {
      spec.issuer = spec.prefix;
    }
    else if (opts.autoPrefix
      && typeof spec.prefix !== 'string'
      && typeof spec.issuer === 'string'
    ) {
      spec.prefix = spec.issuer;
    }

    this.options = opts;
    this.spec = spec;
    this.state = { canBuild: true };
  }

  get b32opts() {
    return cp({ pad: false }, this.options.base32, this.spec.base32);
  }

  /**
   * Accessor for the secret key as a standard Base32 string.
   * @type {string}
   */
  get secret() {
    if (typeof this.spec.secret === 'string') {
      return this.spec.secret;
    }
    if (isTypedArray(this.spec.secret)) {
      return Base32.encode(this.spec.secret, this.b32opts);
    }
    if (this.state.canBuild) {
      return this.buildSecret(true);
    }
    return null;
  }

  set secret(val) {
    this.setSecret(val);
  }

  /**
   * Accessor for the secret key as a Typed Array.
   * @type {IntArray}
   */
  get secretBytes() {
    if (isTypedArray(this.spec.secret)) {
      return this.spec.secret;
    }
    if (typeof this.spec.secret === 'string') {
      return Base32.decode(this.spec.secret, this.b32opts);
    }
    if (this.state.canBuild) {
      return this.buildSecret(false);
    }
    return null;
  }

  set secretBytes(val) {
    this.setSecret(val);
  }

  /**
   * Accessor for the secret key as a human friendly string.
   * 
   * This is the same Base32 string returned by the `secret` accessor,
   * except that this version has spacing to make it more readable by humans.
   * The default is a space between every four characters.
   * @type {string}
   */
  get secretCode() {
    let code = this.secret;
    if (!code) return '';
    return delimited(code, this.options.secretCode);
  }

  set secretCode(val) {
    this.setSecret(val);
  }

  /**
   * Accessor for an optauth:// URI string (built on-demand).
   * @type {string}
   */
  get uri() {
    let spec = this.spec;
    let name = spec.name;
    let type = spec.type.toLowerCase();

    if (typeof spec.prefix === 'string') {
      name = (spec.prefix.trim() + ':' + name);
    }

    let uri = OTP+type+`/${name}?secret=${this.secret}`;

    if (typeof spec.issuer === 'string') {
      uri += '&issuer=' + spec.issuer.trim();
    }

    if (typeof spec.algorithm === 'string') {
      let algo = spec.algorithm.toUpperCase();
      if (O_ALGOS.includes(algo)) {
        uri += '&algorithm=' + algo;
      } else {
        console.error('Ignoring invalid spec.algorithm', spec,
          { validAlgorithms: O_ALGOS });
      }
    }

    if (typeof spec.digits === 'number') {
      uri += '&digits=' + spec.digits;
    }

    if (spec.type === O_TYPES[1]) { // hotp has an extra mandatory parameter
      if (typeof spec.counter === 'number') {
        uri += '&counter=' + spec.counter;
      } else {
        throw new TypeError("spec.counter is mandatory for HOTP");
      }
    }
    else if (typeof spec.period === 'number') {
      uri += '&period=' + spec.period;
    }

    return uri;
  }

  /**
   * Accessor for an optauth:// URL (built on-demand).
   * @type {URL}
   */
  get url() {
    return new URL(this.uri);
  }

  /**
   * Method that builds a new secret key.
   * 
   * This is used by the `secret*` accessor properties if no secret key
   * value was specified in the spec.
   * @protected
   * @param {boolean} [text=false] Return the secret as a Base32 string?
   * @returns {(string|IntArray)}
   */
  buildSecret(text = false) {
    let init = this.spec.makeSecret;
    if (typeof init === 'number') {
      if (init < O_SSIZE[0] || size > O_SSIZE[1]) {
        throw new RangeError(E_SSIZE);
      }
      init = new Uint8Array(init);
    }
    else if (!isTypedArray(init)) {
      throw new TypeError("makeSecret must be a number or TypedArray");
    }

    crypto.getRandomValues(init);

    if (this.options.assignGenerated) {
      this.spec.secret = init;
    }

    return text ? Base32.encode(init, this.b32opts) : init;
  }

  /**
   * Build a HOTP/TOTP class instance for the data in this object.
   * 
   * If you have custom requirements you can call this to get an instance
   * of the proper OTP generation/valdiation class (see @lumjs/encode).
   * 
   * Generally you should likely just use the generate() or verify() methods,
   * as they automatically call this, as well as supplying the secret key value
   * for the corresponding OTP method call.
   * 
   * @param {object} [opts] Options for the HOTP/TOTP class constructor.
   * 
   * The generated options will be composed of several data sources:
   * - Default values based on the `spec.type`:
   *   when 'hotp', `step` defaults to `spec.period`;
   *   when 'totp', `counter` defaults to `spec.counter`;
   * - `this.options`
   * - `spec.otp`
   * - this `opts` argument (overrides all else).
   * 
   * @returns {OTPClass}
   */
  getOTP(opts) {
    let spec = this.spec;
    let algo = (typeof spec.algorithm === 'string') 
      ? spec.algorithm.toUpperCase()
      : null;
    let type = spec.type.toLowerCase();
    let OTPclass = TYPE_CLASSES[type];

    // Compile various sources of options.
    opts = cp(
      (type === O_TYPES[1]
        ? { counter: spec.counter }
        : { step: spec.period }),
      this.options,
      spec.otp,
      opts,
    );

    if (algo && ALGO_MAP[algo]) {
      opts.algorithm = ALGO_MAP[algo];
    }

    //console.debug({algo, type, OTPclass, spec, opts, TYPE_CLASSES});

    return new OTPclass(opts);
  }

  /**
   * Set the secret value.
   * 
   * You can also simply assign any of the supported values to one of the
   * `secret*` accessor properties and they will call this.
   * 
   * @param {(string|IntArray)} val - Secret key value to set.
   * 
   * If this is a string it must be the key data, encoded as Base32. 
   * Any spaces will be stripped, so the `secretCode` format may be used.
   * 
   * @returns {this}
   */
  setSecret(val) {
    if (typeof val === 'string') {
      val = val.replaceAll(/\s*/, ''); // nix spaces
    }
    else if (!isTypedArray(val)) {
      throw new TypeError(E_STYPE);
    }

    this.spec.secret = val;

    return this;
  }

  /**
   * Generate an OTP token code.
   * 
   * Builds a HOTP/TOTP instance, then calls its generate() method.
   * This method will fail if a secret key value has not been set!
   * @param {object} [opts] Options for getOTP() method.
   * @returns {Promise<module:@lumjs/encode~OTPGenerateResult>}
   */
  async generate(opts) {
    this.state.canBuild = false;
    let keyData = this.secretBytes;
    let otp = this.getOTP(opts);
    return otp.generate(keyData);
  }

  /**
   * Verufy an OTP token code.
   * 
   * Builds a HOTP/TOTP instance, then calls the verify() method.
   * This method will fail if a secret key value has not been set!
   * @param {string} token - Token code to verify.
   * @param {object} [opts] Options for getOTP() method.
   * @returns {Promise<module:@lumjs/encode~OTPVerifyResult>}
   */
  async verify(token, opts) {
    this.state.canBuild = false;
    let keyData = this.secretBytes;
    let otp = this.getOTP(opts);
    return otp.verify(token, keyData);
  }

  /**
   * Decode an otpauth:// URL into a spec object.
   * @param {(string|URL)} url - URL to decode.
   * @param {object} [opts] Options.
   * @param {boolean} [opts.strict] A default value for `strict*` options.
   * @param {boolean} [opts.strictUrl=true] Strict URL schema handling?
   * @returns {object} A spec object as used by the OTPAuth constructor.
   */
  static parseUrl(url, opts = {}) {
    let strict = opts.strictUrl ?? opts.strict ?? true;

    if (typeof url === 'string') {
      url = new URL(url);
    }
    else if (!(url instanceof URL)) {
      console.error({ url });
      throw new TypeError('invalid url value');
    }

    if (strict && url.protocol !== OTP.substring(0, OTP.length - 2)) {
      throw new RangeError("invalid url type: " + url.protocol);
    }

    return cp(Object.fromEntries(url.searchParams), {
      type: url.host,
      name: url.pathname.replace(/^\//, ''),
    });
  }

}
