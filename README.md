# lum.otpauth.js

A library for generating and parsing `otpauth*` URLs and QR codes.

The `otpauth://` schema is supported by most TOTP/HOTP authentication apps,
usually in the form of a QR code which is scanned by the app.

The `otpauth-migration://` schema is used by Google Authenticator when
exporting data from app to app. It is also usually in the form of a QR code.

The classes from this package are designed to be able to be integrated
with the TOTP and/or HOTP algorithms from the [@lumjs/encode] package.

## Exports

The default module provides the core functionality of the package.

- `OTPAuth` : A class for working with `otpauth://` URLs.
- `OTPAuthMigration` : A class for working with `otpauth-migration://` URLs.
- `MigrationPayload` : An auto-generated [protobuf] data class.
  This is used by `OTPAuthMigration` when parsing the URL data.
  I'm not sure if this would ever actually be needed by outside code,
  but am exporting it just in case.

## Official URLs

This library can be found in two places:

 * [Github](https://github.com/supernovus/lum.otpauth.js)
 * [NPM](https://www.npmjs.com/package/@lumjs/otpauth)

## Author

Timothy Totten <2010@totten.ca>

## License

[MIT](https://spdx.org/licenses/MIT.html)

[@lumjs/encode]: https://github.com/supernovus/lum.encode.js
[protobuf]: https://github.com/protobufjs/protobuf.js
