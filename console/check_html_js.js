const fs = require('fs');
const html = fs.readFileSync('public/index.html', 'utf8');
const blocks = html.match(/<script>([\s\S]*?)<\/script>/g) || [];
let checked = 0;
for (const block of blocks) {
    if (block.includes('chart')) continue; /* vendor lib */
    const code = block.replace(/<\/?script>/g, '');
    try { new Function(code); checked += 1; }
    catch (e) { console.error('JS ERROR:', e.message); process.exitCode = 1; }
}
console.log(`checked ${checked} inline script block(s)`);
