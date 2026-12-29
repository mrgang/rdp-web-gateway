// 将 src/index.html 压缩为单行并写入 src/index_html.rs。
// 用法: npm run build:frontend
// 步骤: esbuild 压缩内联 CSS 与内联 JS（JS 变量/函数名混淆）→ html-minifier-terser 压缩 HTML。

import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { transform } from 'esbuild';
import { minify as minifyHtml } from 'html-minifier-terser';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const htmlPath = path.join(root, 'src/index.html');
const outPath = path.join(root, 'src/index_html.rs');

const source = await readFile(htmlPath, 'utf8');

const styleMatch = source.match(/<style>([\s\S]*?)<\/style>/);
const scriptMatch = source.match(/<script>([\s\S]*?)<\/script>/);
if (!styleMatch || !scriptMatch) {
  throw new Error('src/index.html 中未找到 <style> 或 <script> 块');
}

// 1. 压缩内联 CSS
const cssResult = await transform(styleMatch[1], {
  loader: 'css',
  minify: true,
  charset: 'utf8',
});
const minCss = cssResult.code.trim();

// 2. 压缩内联 JS：整体包一层 IIFE，使顶层变量/函数也能被混淆改名
const wrappedJs = `(() => {\n${scriptMatch[1]}\n})();`;
const jsResult = await transform(wrappedJs, {
  loader: 'js',
  minify: true,
  charset: 'utf8',
  target: 'es2020',
  legalComments: 'none',
});
const minJs = jsResult.code.trim();

if (!minJs.includes('__AES_KEY_B64__')) {
  throw new Error('压缩后丢失了 __AES_KEY_B64__ 占位符');
}

// 3. 替换回 HTML 并压缩 HTML 外壳
let html = source
  .replace(styleMatch[0], `<style>${minCss}</style>`)
  .replace(scriptMatch[0], `<script>${minJs}</script>`);

html = await minifyHtml(html, {
  collapseWhitespace: true,
  removeComments: true,
  removeAttributeQuotes: true,
  useShortDoctype: true,
  minifyCSS: false,
  minifyJS: false,
  ignoreCustomFragments: [/__AES_KEY_B64__/],
});

if (/[\r\n]/.test(html)) {
  throw new Error('压缩结果仍包含换行符');
}
const placeholderCount = html.split('__AES_KEY_B64__').length - 1;
if (placeholderCount !== 1) {
  throw new Error(`占位符出现次数异常: ${placeholderCount}`);
}

// 4. 选择不会与内容冲突的 raw string 分隔符，生成单行常量
let hashes = '#';
while (html.includes(`"${hashes}`)) hashes += '#';
const literal = `r${hashes}"${html}"${hashes}`;

const rust = `// 本文件由 scripts/minify-frontend.mjs 根据 src/index.html 压缩生成，请勿手动修改。
// 修改页面请编辑 src/index.html 后执行: npm run build:frontend

pub fn html() -> &'static str {
    ${literal}
}
`;

await writeFile(outPath, rust, 'utf8');
console.log(
  `src/index.html ${source.length} B -> src/index_html.rs ${html.length} B (${((1 - html.length / source.length) * 100).toFixed(1)}% 减少)`
);
