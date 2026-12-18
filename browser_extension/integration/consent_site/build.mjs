import {build} from "esbuild";
import {mkdir,copyFile} from "node:fs/promises";
await mkdir("public/oauth",{recursive:true});
for(const [source,target] of [["index.html","public/index.html"],["consent.html","public/oauth/consent.html"],["style.css","public/style.css"]]) await copyFile(source,target);
await build({entryPoints:["consent.mjs"],outfile:"public/consent.js",bundle:true,minify:true,platform:"browser",format:"esm",target:"es2022",legalComments:"eof"});
