const crypto = require("crypto");

const hash = crypto.createHash("md5");
hash.update("test-data");
const digest = hash.digest("hex");

console.log(digest);
