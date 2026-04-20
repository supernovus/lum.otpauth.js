import core from '@lumjs/core';
import { HOTP, TOTP } from '@lumjs/encode/otp';
import { Base32 } from '@lumjs/encode/base';

const { isTypedArray } = core.types;
const cp = Object.assign;
const lock = Object.freeze;

const HMAC_ALGOS = ['SHA-1', 'SHA-256', 'SHA-512'];

const OTP = 'otpauth://',
  O_TYPES = ['totp','hotp'],
  O_ALGOS = HMAC_ALGOS.map(val => val.replace('-','')),
  O_SSIZE = [8,128],
  DEF_SPEC = lock({
    base32: {pad: false},
    codeSpace: 4,
    counter: 0,
    issuer: true,
    prefix: true,
    secretSize: 32,
    type: O_TYPES[0],
  });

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
   * unless it starts with `otpauth://` in which case it will be parsed
   * into a spec object.
   * 
   * @param {string} spec.name - The account name for the registration.
   * 
   * You'd usually use the username or some other unique identifier here.
   * This parameter is MANDATORY, an error will be thrown if it is not
   * specified, is not a string, or is an empty string.
   * 
   * @param {(string|boolean)} [spec.issuer=true] Issuer of the auth token.
   * 
   * If this is a string it'll be used as-is.
   * 
   * If this is set to `true` (the default) then it will check to see
   * if spec.name contains a ':' character, if it does it will be split
   * into `[issuer, name]`; more than one ':' character in the name
   * is forbidden by the Key-Uri-Format specification.
   * 
   * If set to `false` the issuer parameter won't be added at all.
   * 
   * @param {(string|boolean)} [spec.prefix=true] Prefix to prepend to
   * the account name (separated by a ':' character).
   * 
   * If this is set to `true` (the default) and spec.issuer is a string,
   * then spec.prefix will use the spec.issuer value.
   * 
   * Set this to `false` to disable a prefix from being automatically
   * added at all regardless of the spec.issuer value.
   * 
   * TODO: decide what to do with this option.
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
   * @param {(string|ArrayBuffer|TypedArray)} [spec.secret] Secret key data.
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
   * @param {(number|TypedArray)} [spec.makeSecret] Secret generation.
   * 
   * This argument is only ever used when the secret key data is being
   * generated (see spec.secret for details). If it is a number, it will
   * be used as the length for a Uint8Array. If it is a TypedArray, it
   * should be empty but already have a size allocated.
   * 
   */
  constructor(spec) {
    
    if (typeof spec === 'string') {
      if (spec.startsWith(OTP)) {
        spec = this.constructor.parseUrl(spec);
      } else {
        spec = {name: spec};
      }
    }

    spec = cp({}, DEF_SPEC, spec);

    if (typeof spec.name !== 'string') {
      throw new TypeError("spec.name is mandatory and MUST be a string");
    }

    let name = spec.name.trim();
    if (name === '') {
      throw new RangeError("spec.name MUST NOT be empty");
    }

    spec.name = name; // save any trimming.

    if (!O_TYPES.includes(spec.type)) {
      throw new RangeError("spec.type MUST be one of: ".O_TYPES.join(' or '));
    }

    if (typeof spec.issuer === 'string' && spec.prefix === true) {
      spec.prefix = spec.issuer;
    }
    else if (typeof spec.prefix === 'string' && spec.issuer === true) {
      spec.issuer = spec.prefix;
    }

    this.spec = spec;
    this.state = {canBuild: true};
  }

  get b32opts() {
    return Object.assign({}, this.spec.base32);
  }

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

  get secretBytes() {
    if (isTypedArray(this.spec.secret)) {
      return this.spec.secret;
    }
    if (typeof this.spec.secret === 'string') {
      return Base32.decode(this.spec.secret, this.b32opts);
    }
    if (this.state.canBuild) {
      return this.buildSecret(true);
    }
    return null;
  }

  set secretBytes(val) {
    this.setSecret(val);
  }

  get secretCode() {
    let space = this.spec.codeSpace;
    let code = this.secret;
    let parts = [];
    for (let i = 0; i < code.length; i += space) {
      parts.push(code.slice(i, i + n));
    }
    return parts.join(' ');
  }

  set secretCode(val) {
    this.setSecret(val);
  }

  get uri() {
    let spec = this.spec;
    let name = spec.name;

    if (typeof spec.prefix === 'string') {
      name = (spec.prefix.trim()+':'+name);
    }

    let uri = `${OTP+spec.type}/${name}?secret=${this.secret}`;

    if (typeof spec.issuer === 'string') {
      uri += '&issuer=' + spec.issuer.trim();
    }

    if (typeof spec.algorithm === 'string') {
      if (O_ALGOS.includes(spec.algorithm)) {
        uri += '&algorithm=' + spec.algorithm;
      } else {
        console.error('Ignoring invalid spec.algorithm', spec, 
          {validAlgorithms: O_ALGOS});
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

  get url() {
    return new URL(this.uri);
  }

  buildSecret(text=false) {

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
    this.spec.secret = init;

    return text ? Base32.encode(init, this.b32opts) : init;
  }

  getOTP(opts) {
    let spec = this.spec;
    let OTPclass = TYPE_CLASSES(spec.type);

    // Compile various sources of options.
    opts = cp(
      (spec.type === O_TYPES[1] 
        ? {counter: spec.counter} 
        : {step: spec.period}), 
      spec.otp, 
      opts,
    );

    if (spec.algorithm && ALGO_MAP[spec.algorithm]) {
      opts.algorithm = ALGO_MAP[spec.algorithm];
    }

    return new OTPclass(opts);
  }

  setSecret(val) {
    if (typeof val === 'string') {
      val = val.replaceAll(/\s*/, ''); // nix spaces
    }
    else if (!isTypedArray(val)) {
      throw new TypeError(E_STYPE);
    }

    this.spec.secret = val;
  }

  async generate(opts) {
    this.state.canBuild = false;
    let keyData = this.secretBytes;
    let otp = this.getOTP(opts);
    return otp.generate(keyData);    
  }

  async verify(token, opts) {
    this.state.canBuild = false;
    let keyData = this.secretBytes;
    let otp = this.getOTP(opts);
    return otp.verify(token, keyData);
  }

  static parseUrl(url, strict=true) {
    if (typeof url === 'string') {
      url = new URL(url);
    }
    else if (!(url instanceof URL)) {
      console.error({url});
      throw new TypeError('invalid url value');
    }

    if (strict && url.protocol !== OTP.substring(0, OTP.length-2)) {
      throw new RangeError("invalid url type: "+url.protocol);
    }

    return cp(Object.fromEntries(url.searchParams), 
    {
      type: url.host,
      name: url.pathname.replace(/^\//, ''),
    });
  }

}
