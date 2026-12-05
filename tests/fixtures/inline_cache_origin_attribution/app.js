/* global req */
const child_process = require('child_process');
const fs = require('fs');

function passthrough(value) {
    return value;
}

// Both calls share a cache signature and must retain their own request source.
const firstInput = req.query.first;
const first = passthrough(firstInput);
child_process.exec(first);

const secondInput = req.query.second;
const second = passthrough(secondInput);
fs.writeFileSync(second, 'x');
