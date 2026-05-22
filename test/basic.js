import Tests from '@lumjs/tests';
import { OTPAuth, OTPAuthMigration } from '../lib/index.js';
import data from './data/basic-dataset.js';

const OAM = 'otpauth-migration: ';
const OAS = OAM+'spec.';
const OAP = OAS+'otpParameters.';
const OAT = 'otpauth: '
const OAG = OAT+'generate() ';
const OAV = OAT+'verify(';

const plan = 22;
const t = Tests.new({module: import.meta, plan});

// An instance using only defaults, with a single user account.
let oam = new OTPAuthMigration(data.oam);
let oas = oam.spec;
let oap = oas.otpParameters[0];

for (let key in data.spec) {
  t.is(oas[key], data.spec[key], OAS+key);
}

for (let key in data.params) {
  t.is(oap[key], data.params[key], OAP+key)
}

t.is(oam.items.length, data.len, OAM+'items.length');

let oat = oam.items[0];

t.is(oat.uri, data.oat, OAT+'uri');
t.isa(oat.url, URL, OAT+'url');

t.async(async function() {
  let std = data.generate;
  let res = await oat.generate({time: std.time});

  t.is(res.code, std.resCode, OAG+'res.code');
  t.is(res.toString(), std.resStr, OAG+'res.toString()');

  for (std of data.verify) {
    res = await oat.verify(std.token, {time: std.time});
    for (let key in std.res) {
      t.is(res[key], std.res[key], OAV+std.name+') res.'+key);
    }
  }
});

t.done();

export default t;
