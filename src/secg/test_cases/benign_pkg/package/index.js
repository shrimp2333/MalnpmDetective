const os = require('os');
const fs = require('fs');

const platform = os.platform();
const configPath = '/etc/app/config.' + platform;
const config = fs.readFileSync(configPath, 'utf8');
console.log(config.length);
