const cp = require("child_process");
module.exports = () => cp.execSync("git status").toString();
