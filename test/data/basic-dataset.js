const offset = 1000000;
const time = 1779477909377;
const token = "353792";

const data = {
  generate: {
    resCode: token,
    resStr: "353 792",
    time,
  },

  len: 1,

  oam: "otpauth-migration://offline?data=Ck4KILK3DCEWm%2F25DBWILfYgcR0HmuJaxjTlNgyWJTMmtyBFEg9ib2JAZXhhbXBsZS5jb20gASgBMAJCEzBmODlmMjE3NjM1NzI2NDM0MjEQAhgBIAA%3D",
  oat: "otpauth://totp/bob@example.com?secret=WK3QYIIWTP63SDAVRAW7MIDRDUDZVYS2YY2OKNQMSYSTGJVXEBCQ&algorithm=SHA1&digits=6",

  params: {
    name: 'bob@example.com',
    algorithm: 1,
    digits: 1,
    type: 2,
  },

  spec: {
    version: 2,
    batchSize: 1,
    batchIndex: 0,
  },

  verify: [
    {
      name: 'valid, exact',
      time,
      token,
      res: {ok: true, delta: 0}
    },
    {
      name: 'valid, but late',
      time: time + offset,
      token,
      res: {ok: true, delta: -33},
    },
    {
      name: 'valid, but early',
      time: time - offset,
      token,
      res: {ok: true, delta: 34},
    },
    {
      name: 'invalid, too late',
      time: time + offset * 2,
      token,
      res: {ok: false, delta: null},
    },
    {
      name: 'invalid, too early',
      time: time - offset * 2,
      token,
      res: {ok: false, delta: null},
    },
  ],
}

export default data;
