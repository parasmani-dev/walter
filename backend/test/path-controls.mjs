import { gzipSync } from 'node:zlib';

export function controlArchive(entries) {
  const chunks=[];
  for (const [name,type,content,link] of entries) {
    const data=Buffer.from(content), header=Buffer.alloc(512);
    header.write(name); header.write('0000644',100); header.write(data.length.toString(8).padStart(11,'0'),124); header.write(type,156);
    if (link) header.write(link,157);
    chunks.push(header,data,Buffer.alloc((512-data.length%512)%512));
  }
  return gzipSync(Buffer.concat([...chunks,Buffer.alloc(1024)]));
}

const dynamicBase = [
  ['repo/package.json','0','{"scripts":{"build":"tsc"}}'],
  ['repo/tsconfig.json','0','{"exclude":["data/examples/**"]}'],
  ['repo/data/examples/sample.ts','0','export function sample(req) { db.query("SELECT name FROM entries WHERE name = " + req.query.name); }'],
  ['repo/reader.ts','0',[
    'import fs from "node:fs";',
    'const directory = "data/examples";',
    'export function show(res) {',
    '  const list = fs.readdirSync(directory);',
    '  res.json(list.map(file => fs.readFileSync(`${directory}/${file}`).toString()));',
    '}'
  ].join('\n')]
];

const linkedPaths = [
  ['repo/routes.js','0',[
    'const path = require("node:path");',
    'const fs = require("node:fs");',
    'function lexical(req, res) {',
    '  const candidate = path.resolve("/app/public", req.params.file);',
    '  if (!candidate.startsWith("/app/public" + path.sep)) return;',
    '  lexicalFile(candidate, res);',
    '}',
    'function physical(req, res) {',
    '  const candidate = fs.realpathSync(path.resolve("/app/public", req.params.file));',
    '  if (!candidate.startsWith("/app/public" + path.sep)) return;',
    '  physicalFile(candidate, res);',
    '}',
    'function lexicalFile(file, res) { res.sendFile(file); }',
    'function physicalFile(file, res) { res.sendFile(file); }'
  ].join('\n')],
  ['repo/public/reference','2','','../shared'],
  ['repo/shared/readme.txt','0','sample text']
];

export const pathControls = [
  {id:'text-only-example',entries:dynamicBase,targets:[['data/examples/sample.ts',1,'DISMISSED','DISMISSED']]},
  {id:'dynamic-import',entries:[...dynamicBase,['repo/loader.ts','0',[
    'const examples = "./data/examples/";',
    'export function load(name) { return import(`${examples}${name}`); }'
  ].join('\n')]],targets:[['data/examples/sample.ts',1,'DISMISSED','VERIFIED']]},
  {id:'dynamic-require',entries:[...dynamicBase,['repo/loader.cjs','0',[
    'const base = "./data/";',
    'exports.load = name => require(base + "examples/" + name);'
  ].join('\n')]],targets:[['data/examples/sample.ts',1,'DISMISSED','VERIFIED']]},
  {id:'symlink-boundaries',entries:linkedPaths,targets:[['routes.js',13,'DISMISSED','NEEDS_REVIEW'],
    ['routes.js',14,'UNFLAGGED','DISMISSED']]}
];

export const asyncPathControls = [{id:'async-path-boundaries',entries:[
  ['repo/routes.mjs','0',[
    'import path from "node:path";',
    'import fs from "node:fs/promises";',
    'async function stable(req, res) {',
    '  const checked = await fs.realpath(path.resolve("/app/public", req.params.name));',
    '  if (!checked.startsWith("/app/public" + path.sep)) return;',
    '  stableFile(checked, res);',
    '}',
    'async function changed(req, res) {',
    '  const checked = await fs.realpath(path.resolve("/app/public", req.params.name));',
    '  if (!checked.startsWith("/app/public" + path.sep)) return;',
    '  await fs.rename("/app/staging/document", checked);',
    '  changedFile(checked, res);',
    '}',
    'async function rechecked(req, res) {',
    '  const before = await fs.realpath(path.resolve("/app/public", req.params.name));',
    '  if (!before.startsWith("/app/public" + path.sep)) return;',
    '  await fs.rename("/app/staging/document", before);',
    '  const after = await fs.realpath(before);',
    '  if (!after.startsWith("/app/public" + path.sep)) return;',
    '  recheckedFile(after, res);',
    '}',
    'function stableFile(file, res) { res.sendFile(file); }',
    'function changedFile(file, res) { res.sendFile(file); }',
    'function recheckedFile(file, res) { res.sendFile(file); }'
  ].join('\n')],
  ['repo/public/reference','2','','../shared'],
  ['repo/shared/readme.txt','0','sample text']
],targets:[['routes.mjs',22,'UNFLAGGED','DISMISSED'],['routes.mjs',23,'UNFLAGGED','NEEDS_REVIEW'],
  ['routes.mjs',24,'UNFLAGGED','DISMISSED']]}];

const callbacks=[
  'import path from "node:path";',
  'import fs from "node:fs/promises";',
  'function replace(file) { return fs.rename("/app/staging/document", file); }',
  'function forward(file) { const alias = file; return replace(alias); }',
  'function invoke(task) { return task(); }',
  'function invokeWith(task, file) { return task(file); }',
  'function defer(task) { const deferred = () => { task(); }; return deferred; }',
];
const controlPaths=[
  ['helper', 'await forward(checked);', 'DISMISSED','NEEDS_REVIEW'],
  ['callback', 'await invoke(() => { return replace(checked); });', 'DISMISSED','NEEDS_REVIEW'],
  ['callbackArgument', 'await invokeWith(value => replace(value), checked);', 'DISMISSED','NEEDS_REVIEW'],
  ['continuation', 'await Promise.resolve().then(() => fs.rename("/app/staging/document", checked));', 'NEEDS_REVIEW','NEEDS_REVIEW'],
  ['deferred', 'defer(() => { return replace(checked); });', 'DISMISSED','DISMISSED'],
  ['unused', 'const later = () => fs.rename("/app/staging/document", checked);', 'NEEDS_REVIEW','DISMISSED'],
  ['invokedLater', 'const later = () => fs.rename("/app/staging/document", checked); await later();', 'NEEDS_REVIEW','NEEDS_REVIEW'],
  ['unrelated', 'await forward("/app/staging/other-document");', 'DISMISSED','DISMISSED'],
];
const callbackTargets=[];
for (const [name,body,before,after] of controlPaths) {
  callbacks.push(`async function ${name}(req, res) {`,
    '  const checked = await fs.realpath(path.resolve("/app/public", req.params.name));',
    '  if (!checked.startsWith("/app/public" + path.sep)) return;', '  '+body,
    `  ${name}File(checked, res);`,'}');
  callbacks.push(`function ${name}File(file, res) { res.sendFile(file); }`);
  callbackTargets.push(['routes.mjs',callbacks.length,before,after]);
}

export const callbackPathControls=[{id:'callback-path-changes',entries:[
  ['repo/routes.mjs','0',callbacks.join('\n')], ['repo/public/reference','2','','../shared']
],targets:callbackTargets}];

export const storedTextControls=[{id:'stored-profile-text',entries:[
  ['repo/user.ts','0',[
    'import { Model, DataTypes } from "sequelize";',
    'export class Users extends Model {}',
    'Users.init({ username: { type: DataTypes.STRING } }, {});'
  ].join('\n')],
  ['repo/save.ts','0',[
    'import { Users } from "./user";',
    'export async function save(req) {',
    '  const user = await Users.findByPk(req.params.id);',
    '  await user.update({ username: req.body.username });',
    '}'
  ].join('\n')],
  ['repo/display.ts','0',[
    'import { Users } from "./user";',
    'export async function display(req, res) {',
    '  const user = await Users.findByPk(req.params.id);',
    '  const stored = user.username;',
    '  res.type("text/plain");',
    '  res.send(stored);',
    '}'
  ].join('\n')],
  ['repo/evaluate.ts','0',[
    'import { Users } from "./user";',
    'export async function evaluate(req, res) {',
    '  const user = await Users.findByPk(req.params.id);',
    '  const stored = user.username;',
    '  res.type("text/plain");',
    '  const evaluated = eval(stored);',
    '  res.send(evaluated);',
    '}'
  ].join('\n')]
],targets:[['display.ts',6,'NEEDS_REVIEW','DISMISSED'],['evaluate.ts',6,'NEEDS_REVIEW','NEEDS_REVIEW']]}];

const checked=[
  '  const checked = await fs.realpath(path.resolve("/app/public", req.params.name));',
  '  if (!checked.startsWith("/app/public" + path.sep)) return;',
];
const importedRoutes=[
  'import fs from "node:fs/promises";',
  'import path from "node:path";',
  'import { replace as updateFile } from "./file-tools.js";',
  'async function mutated(req,res) {', ...checked,
  '  await updateFile(checked);',
  '  res.sendFile(checked);',
  '}',
  'async function unused(req,res) {', ...checked,
  '  const later = () => updateFile(checked);',
  '  res.sendFile(checked);',
  '}',
];
const router=[
  'import express from "express";',
  'import fs from "node:fs/promises";',
  'import path from "node:path";',
  'const router = express.Router();',
  'router.get("/changed/:name", async (req,res,next) => {', ...checked,
  '  res.locals.checked = checked;', '  next();',
  '}, async (req,res,next) => {',
  '  const relayed = res.locals.checked;',
  '  await fs.rename("/app/staging/document", relayed);',
  '  next();', '}, (req,res) => {',
  '  res.sendFile(res.locals.checked);', '});',
  'router.get("/stable/:name", async (req,res,next) => {', ...checked,
  '  res.locals.checked = checked;', '  next();',
  '}, (req,res) => {', '  res.sendFile(res.locals.checked);', '});',
];
const render=[
  'import { Users } from "./user";',
  'import escapeHtml from "escape-html";',
  'import express from "express";', 'const router = express.Router();',
  'router.get("/profile", (req,res,next) => {',
  '  res.set("Content-Type", "text/plain");', '  next();', '}, async (req,res) => {',
  '  const profile = await Users.findByPk(req.params.id);', '  const saved = profile.username;',
  '  res.send(saved);', '});',
  'router.get("/override", (req,res,next) => {',
  '  res.type("text/plain");', '  next();', '}, async (req,res) => {',
  '  const other = await Users.findByPk(req.params.id);', '  const saved = other.username;',
  '  res.type("text/html");', '  res.send(saved);', '});',
  'export async function renderText(req,res) {',
  '  const record = await Users.findByPk(req.params.id);', '  const saved = record.username;',
  '  res.send(`<p>${escapeHtml(saved)}</p>`);',
  '  res.send(`<p>${saved}</p>`);',
  '  res.send(`<script>${escapeHtml(saved)}</script>`);', '}',
];
export const frameworkControls=[
  {id:'imported-file-change',entries:[['repo/route.ts','0',importedRoutes.join('\n')],
    ['repo/file-tools.ts','0','import fs from "node:fs/promises";\nexport async function replace(file: string) { await fs.rename("/app/staging/document", file); }']
  ],targets:[['route.ts',8,'DISMISSED','NEEDS_REVIEW'],['route.ts',14,'DISMISSED','DISMISSED']]},
  {id:'commonjs-file-change',entries:[
    ['repo/route.js','0',[
      'const fs = require("node:fs/promises");', 'const path = require("node:path");',
      'const tools = require("./file-tools");','async function route(req,res) {',...checked,
      '  await tools.move(checked);','  res.sendFile(checked);','}'
    ].join('\n')],
    ['repo/file-tools.js','0','const fs = require("node:fs/promises");\nasync function move(file) { await fs.rename("/app/staging/document", file); }\nmodule.exports = { move };']
  ],targets:[['route.js',8,'DISMISSED','NEEDS_REVIEW']]},
  {id:'express-route-chain',entries:[['repo/router.mjs','0',router.join('\n')]],targets:[
    ['router.mjs',15,'UNFLAGGED','NEEDS_REVIEW'],['router.mjs',23,'UNFLAGGED','DISMISSED']]},
  {id:'framework-rendering',entries:[...storedTextControls[0].entries.slice(0,2),['repo/render.ts','0',render.join('\n')]],targets:[
    ['render.ts',11,'NEEDS_REVIEW','DISMISSED'],['render.ts',20,'NEEDS_REVIEW','NEEDS_REVIEW'],['render.ts',25,'NEEDS_REVIEW','DISMISSED'],
    ['render.ts',26,'NEEDS_REVIEW','NEEDS_REVIEW'],['render.ts',27,'NEEDS_REVIEW','NEEDS_REVIEW']]},
];

const storageEntries=storedTextControls[0].entries.slice(0,2);
const namedRouter=[
  'import { Users } from "./user";',
  'import express from "express";',
  'const early = express.Router();',
  'const late = express.Router();',
  'const skipped = express.Router();',
  'const mixed = express.Router();',
  'const other = express.Router();',
  'const prefix = express.Router();',
  'early.use(asText);',
  'early.get("/profile", showEarly);',
  'late.get("/profile", showLate);',
  'late.use(asText);',
  'skipped.get("/route", skipRoute, asText, showSkippedRoute);',
  'skipped.get("/router", skipRouter, asText, showSkippedRouter);',
  'mixed.use(asText);',
  'mixed.get("/profile", pass, showMixed);',
  'other.get("/profile", showMixed);',
  'other.get("/inline", asText, showInlineChain);',
  'prefix.use("/other", asText);',
  'prefix.get("/profile", showOutsideMount);',
  'function skipRoute(req,res,next) { return next("route"); }',
  'function skipRouter(req,res,next) { return next("router"); }',
  'function pass(req,res,next) { next(); }',
  'function asText(req,res,next) { res.type("text/plain"); next(); }',
];
const namedTargets=[
  ['showEarly','DISMISSED'],['showLate','NEEDS_REVIEW'],['showSkippedRoute','NEEDS_REVIEW'],
  ['showSkippedRouter','NEEDS_REVIEW'],['showMixed','NEEDS_REVIEW'],['showInlineChain','DISMISSED'],
  ['showOutsideMount','NEEDS_REVIEW'],
].map(([name,after])=>{
  namedRouter.push(`async function ${name}(req,res) {`,
    '  const profile = await Users.findByPk(req.params.id);','  const saved = profile.username;',
    '  res.send(saved);','}');
  return ['router.ts',namedRouter.length-1,'NEEDS_REVIEW',after];
});
namedRouter.push(
  'const inline = express.Router();',
  'const arrowText = (req,res,next) => {',
  '  res.type("text/plain")','  return next()','}',
  'const arrowShow = async (req,res) => {',
  '  const profile = await Users.findByPk(req.params.id);',
  '  const saved = profile.username;',
  '  res.send(saved);','};',
  'inline.use(arrowText)',
  'inline.get("/arrow", arrowShow)');
namedTargets.push(['router.ts',namedRouter.length-3,'NEEDS_REVIEW','DISMISSED']);

const templateRouter=[
  'import { Users } from "./user";','import express from "express";','const app = express();',
  'app.get("/profile", show);',
  'async function show(req,res) {',
  '  const profile = await Users.findByPk(req.params.id);',
  '  const saved = profile.username;',
  '  res.render("profile.ejs", {username: saved});',
  '  res.render("raw.ejs", {username: saved});',
  '  res.render("script.ejs", {username: saved});',
  '  res.render("attribute.ejs", {username: saved});',
  '  res.render("profile.ejs", {other: saved});',
  '  res.render("missing.ejs", {username: saved});','}',
];
const templateEntries=[...storageEntries,['repo/templates.ts','0',templateRouter.join('\n')],
  ['repo/views/profile.ejs','0','<p>\n  <%= username %>\n</p>'],
  ['repo/views/raw.ejs','0','<p><%- username %></p>'],
  ['repo/views/script.ejs','0','<script><%= username %></script>'],
  ['repo/views/attribute.ejs','0','<span title="<%= username %>"></span>'],
];

export const orderedFrameworkControls=[
  {id:'named-express-order',entries:[...storageEntries,['repo/router.ts','0',namedRouter.join('\n')]],targets:namedTargets},
  {id:'two-imported-file-changes',entries:[
    ['repo/route.ts','0',importedRoutes.join('\n').replace('./file-tools.js','./wrapper.js').replace('await updateFile(checked);','await updateFile("ignored", checked);').replace('() => updateFile(checked)','() => updateFile("ignored", checked)')],
    ['repo/wrapper.ts','0','import { move as replaceFile } from "./file-tools.js";\nexport async function replace(label: string, file: string) { await replaceFile(file); }'],
    ['repo/file-tools.ts','0','import fs from "node:fs/promises";\nexport async function move(file: string) { await fs.rename("/app/staging/document", file); }'],
  ],targets:[['route.ts',8,'DISMISSED','NEEDS_REVIEW'],['route.ts',14,'DISMISSED','DISMISSED']]},
  {id:'two-commonjs-file-changes',entries:[
    ['repo/route.js','0',frameworkControls[1].entries[0][2].replace('./file-tools','./wrapper')],
    ['repo/wrapper.js','0','const tools = require("./file-tools");\nasync function move(file) { await tools.move(file); }\nmodule.exports = { move };'],
    frameworkControls[1].entries[1],
  ],targets:[['route.js',8,'DISMISSED','NEEDS_REVIEW']]},
  {id:'escaped-template-files',entries:templateEntries,targets:Array.from({length:6},(_,i)=>[
    'templates.ts',8+i,'UNFLAGGED',i===0 ? 'DISMISSED' : 'NEEDS_REVIEW'])},
  {id:'custom-template-engine',entries:[
    ...storageEntries,['repo/templates.ts','0',templateRouter.join('\n').replace('const app = express();','const app = express(); app.engine("ejs", customEngine);')],
    templateEntries[3],
  ],targets:[['templates.ts',8,'UNFLAGGED','NEEDS_REVIEW']]},
  {id:'pug-rendering',entries:[
    ...storageEntries,
    ['repo/templates.ts','0',[...templateRouter.slice(0,7),
      '  res.render("escaped.pug", {username: saved});',
      '  res.render("interpolation.pug", {username: saved});',
      '  res.render("raw.pug", {username: saved});',
      '  res.render("mixed.pug", {username: saved});','}'].join('\n')],
    ['repo/views/escaped.pug','0','doctype html\nhtml\n  body\n    p= username'],
    ['repo/views/interpolation.pug','0','p Hello #{username}.'],
    ['repo/views/raw.pug','0','p!= username'],
    ['repo/views/mixed.pug','0','p= username\nscript.\n  const name = "#{username}"'],
  ],targets:[['templates.ts',8,'NEEDS_REVIEW','DISMISSED'],['templates.ts',9,'NEEDS_REVIEW','DISMISSED'],
    ['templates.ts',10,'NEEDS_REVIEW','NEEDS_REVIEW'],['templates.ts',11,'NEEDS_REVIEW','NEEDS_REVIEW']]},
  {id:'pug-compiled-source',entries:[
    ...storageEntries,
    ['repo/templates.ts','0',[
      'import { Users } from "./user";',
      'import fs from "node:fs/promises";',
      'import pug from "pug";',
      'async function dynamic(req,res) {',
      '  const profile = await Users.findByPk(req.params.id);',
      '  const saved = profile.username;',
      '  let text = await fs.readFile("views/profile.pug", "utf8");',
      '  text = text.replace(/_value_/g, saved);',
      '  const render = pug.compile(text);',
      '  res.send(render({}));','}',
      'async function fixed(req,res) {',
      '  const profile = await Users.findByPk(req.params.id);',
      '  const saved = profile.username;',
      '  const text = await fs.readFile("views/fixed.pug", "utf8");',
      '  const render = pug.compile(text);',
      '  res.send(render({username:saved}));','}',
    ].join('\n')],
    ['repo/views/profile.pug','0','p _value_'],
    ['repo/views/fixed.pug','0','p= username'],
  ],targets:[['templates.ts',10,'UNFLAGGED','NEEDS_REVIEW'],['templates.ts',17,'NEEDS_REVIEW','DISMISSED']]},
  {id:'pug-replacement-guard',entries:[
    ...storageEntries,
    ['repo/templates.ts','0',[
      'import { Users } from "./user";',
      'import fs from "node:fs/promises";',
      'import pug from "pug";',
      'async function renderUser(req,res) {',
      '  const profile = await Users.findByPk(req.params.id);',
      '  let saved = profile.username;',
      '  if (req.query.annotate) { saved = "name: " + saved; }',
      '  let text = await fs.readFile("views/profile.pug", "utf8");',
      '  if (saved) { text = text.replace(/_value_/g, saved); }',
      '  const render = pug.compile(text);',
      '  res.send(render({}));','}',
    ].join('\n')],
    ['repo/views/profile.pug','0','p _value_'],
  ],targets:[['templates.ts',11,'NEEDS_REVIEW','NEEDS_REVIEW']]},
  {id:'pug-fixed-on-every-branch',entries:[
    ...storageEntries,
    ['repo/templates.ts','0',[
      'import { Users } from "./user";',
      'import fs from "node:fs/promises";',
      'import pug from "pug";',
      'async function show(req,res) {',
      '  const profile = await Users.findByPk(req.params.id);',
      '  const saved = profile.username;',
      '  const text = await fs.readFile("views/profile.pug", "utf8");',
      '  const render = pug.compile(text);',
      '  if (req.query.preview) {',
      '    res.set("Cache-Control", "no-store");',
      '    return res.send(render({username:saved}));',
      '  }',
      '  return res.send(render({username:saved}));',
      '}',
    ].join('\n')],
    ['repo/views/profile.pug','0','p= username'],
  ],targets:[['templates.ts',11,'DISMISSED','DISMISSED'],['templates.ts',13,'DISMISSED','DISMISSED']]},
];

const routeFile=definition=>['repo/router.ts','0',[
  'import { Users } from "./user";','import express from "express";','const router = express.Router();',
  ...definition,
  'router.get("/profile", async (req,res) => {',
  '  const profile = await Users.findByPk(req.params.id);','  const saved = profile.username;',
  '  res.send(saved);','});','export default router;',
].join('\n')];
const mountServer=lines=>['repo/server.ts','0',[
  'import express from "express";','import router from "./router.js";',
  'import { asText as header } from "./headers.js";','const app = express();',...lines,
].join('\n')];
const importedHeader=['repo/headers.ts','0','export function asText(req,res,next) { res.type("text/plain"); next(); }'];
const layoutRoute=['repo/show.ts','0',[
  'import { Users } from "./user";','import express from "express";','const app = express();',
  'app.get("/profile", async (req,res) => {',
  '  const profile = await Users.findByPk(req.params.id);','  const saved = profile.username;',
  '  res.render("layout.ejs", {username: saved});',
  '  res.render("raw-layout.ejs", {username: saved});',
  '  res.render("missing-layout.ejs", {username: saved});',
  '  res.render("cyclic-layout.ejs", {username: saved});',
  '  res.render("dynamic-layout.ejs", {username: saved});',
  '  res.render("attribute-layout.ejs", {username: saved});','});',
].join('\n')];
const view=(name,source)=>['repo/views/'+name+'.ejs','0',source];

export const mountedFrameworkControls=[
  {id:'imported-router-middleware',entries:[...storageEntries,importedHeader,routeFile([
    'import { asText as header } from "./headers.js";','router.use(header);',
  ])],targets:[['router.ts',9,'NEEDS_REVIEW','DISMISSED']]},
  {id:'mounted-router',entries:[...storageEntries,importedHeader,routeFile([]),mountServer([
    'const branch = express.Router();','app.use("/api", header, branch);','branch.use("/v1", router);',
  ])],targets:[['router.ts',7,'NEEDS_REVIEW','DISMISSED']]},
  {id:'mounted-router-registered-first',entries:[...storageEntries,importedHeader,routeFile([]),mountServer([
    'app.use("/api", router);','app.use(header);',
  ])],targets:[['router.ts',7,'NEEDS_REVIEW','NEEDS_REVIEW']]},
  {id:'mounted-router-multiple-mounts',entries:[...storageEntries,importedHeader,routeFile([]),mountServer([
    'app.use("/text", header, router);','app.use("/other", router);',
  ])],targets:[['router.ts',7,'NEEDS_REVIEW','NEEDS_REVIEW']]},
  {id:'mounted-router-unknown-use',entries:[...storageEntries,importedHeader,routeFile([]),mountServer([
    'app.use("/api", header, router);',
  ]),['repo/consumer.ts','0','import * as routes from "./router.js";\nregisterIndependently(routes.default);']],
    targets:[['router.ts',7,'NEEDS_REVIEW','NEEDS_REVIEW']]},
  {id:'mounted-router-skipped',entries:[...storageEntries,importedHeader,routeFile([]),mountServer([
    'function skip(req,res,next) { next("router"); }',
    'app.use("/api", skip, header, router);',
  ])],targets:[['router.ts',7,'NEEDS_REVIEW','NEEDS_REVIEW']]},
  {id:'commonjs-route-middleware',entries:[...storageEntries,
    ['repo/headers.js','0','function header(req,res,next) { res.set("Content-Type", "text/plain"); next(); }\nmodule.exports = { header };'],
    ['repo/router.ts','0',[
      'import { Users } from "./user";','import express from "express";','const router = express.Router();',
      'const header = require("./headers").header;',
      'router.get("/profile", header, async (req,res) => {',
      '  const profile = await Users.findByPk(req.params.id);','  const saved = profile.username;','  res.send(saved);','});',
    ].join('\n')],
  ],targets:[['router.ts',8,'NEEDS_REVIEW','DISMISSED']]},
  {id:'ejs-layout-includes',entries:[...storageEntries,layoutRoute,
    view('layout','<%- include("partials/head") %>\n<main><%- include("partials/content.ejs") %></main>\n<%- include("partials/foot") %>'),
    view('partials/head','<!doctype html><html><head><title>Profile</title></head><body>'),
    view('partials/foot','</body></html>'),
    view('partials/content','<section><%- include("name") %></section>'),
    view('partials/name','<p>\n<%= username %>\n</p>'),
    view('raw-layout','<main><%- include("partials/raw") %></main>'),
    view('partials/raw','<p><%- username %></p>'),
    view('missing-layout','<main><%- include("partials/missing") %></main>'),
    view('cyclic-layout','<p><%- include("cyclic-layout") %></p>'),
    view('dynamic-layout','<p><%- include(variant) %></p>'),
    view('attribute-layout','<div class="<%- include("partials/name") %>"></div>'),
  ],targets:Array.from({length:6},(_,i)=>['show.ts',7+i,'NEEDS_REVIEW',i===0?'DISMISSED':'NEEDS_REVIEW'])},
];

const heldOutLayout = [
  'import { Users } from "./user";', 'import express from "express";', 'const app = express();',
  'app.get("/profile", async (req,res) => {',
  '  const profile = await Users.findByPk(req.params.id);', '  const saved = profile.username;',
  '  const selected = req.query.compact ? "safe.ejs" : "raw.ejs";',
  '  res.render("safe.ejs", {username: saved});',
  '  res.render(selected, {username: saved});',
  '  res.render(req.query.view, {username: saved});',
  '  res.render("safe", {username: saved});',
  '  res.render("computed-include.ejs", {username: saved});',
  '  res.render("layout-slot.ejs", {username: saved});',
  '});',
];

const heldOutRouterCases = [
  {id:'direct', lines:['router.use(asText);','router.get("/profile", show);'], before:'DISMISSED', after:'DISMISSED'},
  {id:'alias-override', lines:['router.use(asText);','const alias = router;','alias.use(asHtml);','router.get("/profile", show);'],
    before:'DISMISSED', after:'NEEDS_REVIEW'},
  {id:'computed-registration', lines:['router.use(asText);','router["use"](asHtml);','router.get("/profile", show);'],
    before:'DISMISSED', after:'NEEDS_REVIEW'},
  {id:'fluent-registration', lines:['router.use(asText);','router.route("/profile").get(show);'], before:'NEEDS_REVIEW', after:'DISMISSED'},
  {id:'callback-array', lines:['router.get("/profile", [asText, show]);'], before:'NEEDS_REVIEW', after:'DISMISSED'},
  {id:'conditional-override', lines:['router.use(asText);','if (featureEnabled) router.use(asHtml);','router.get("/profile", show);'],
    before:'NEEDS_REVIEW', after:'NEEDS_REVIEW'},
];

export const heldOutFrameworkControls = [
  {id:'held-out-ejs-selection',entries:[...storageEntries,['repo/show.ts','0',heldOutLayout.join('\n')],
    view('safe','<main><%- include("partial") %></main>'),
    view('partial','<p><%= username %></p>'),
    view('raw','<main><%- username %></main>'),
    view('computed-include','<main><%- include(activePartial) %></main>'),
    view('layout-slot','<main><% if (layout) { %><%- body %><% } else { %><p><%= username %></p><% } %></main>'),
  ],targets:[
    ['show.ts',8,'DISMISSED','DISMISSED'],
    ['show.ts',9,'UNFLAGGED','NEEDS_REVIEW'],
    ['show.ts',10,'UNFLAGGED','NEEDS_REVIEW'],
    ['show.ts',11,'UNFLAGGED','NEEDS_REVIEW'],
    ['show.ts',12,'NEEDS_REVIEW','NEEDS_REVIEW'],
    ['show.ts',13,'NEEDS_REVIEW','NEEDS_REVIEW'],
  ]},
  ...heldOutRouterCases.map(({id,lines,before,after})=>{
    const source=[
      'import { Users } from "./user";','import express from "express";','const router = express.Router();',
      'function asText(req,res,next) { res.type("text/plain"); next(); }',
      'function asHtml(req,res,next) { res.type("text/html"); next(); }',
      ...lines,
      'async function show(req,res) {',
      '  const profile = await Users.findByPk(req.params.id);','  const saved = profile.username;',
      '  res.send(saved);','}',
    ];
    return {id:'held-out-router-'+id,entries:[...storageEntries,['repo/router.ts','0',source.join('\n')]],
      targets:[['router.ts',source.length-1,before,after]]};
  }),
];

const routeCases=[
  {id:'verbs',registration:['router.route("/profile")','.get([asText, showGet]).post(showPost);'],
    outcomes:[['showGet','DISMISSED'],['showPost','NEEDS_REVIEW']]},
  {id:'unsupported-overlap',registration:['router.route("/profile").all(asText).get(show);'],outcomes:[['show','NEEDS_REVIEW']]},
  {id:'named-array',registration:['const handlers = [[asText], show];','router.get("/profile", handlers);'],outcomes:[['show','DISMISSED']]},
  {id:'mutated-array',registration:['const handlers = [asText, show];','handlers.unshift(asHtml);','router.get("/profile", handlers);'],
    outcomes:[['show','NEEDS_REVIEW']]},
  {id:'spread-array',registration:['router.get("/profile", [asText, ...additional, show]);'],outcomes:[['show','NEEDS_REVIEW']]},
  {id:'skipped-array',registration:['router.route("/profile").get([skipRoute, asText, show]);'],outcomes:[['show','NEEDS_REVIEW']]},
  {id:'middleware-array',registration:['router.use([pass, [asText]]);','router.route("/profile").get(show);'],outcomes:[['show','DISMISSED']]},
  {id:'empty-mount-path-array',registration:['router.use([], asText);','router.get("/profile", show);'],
    outcomes:[['show','NEEDS_REVIEW']]},
  {id:'late-middleware',registration:['router.route("/profile").get(show);','router.use([asText]);'],outcomes:[['show','NEEDS_REVIEW']]},
];
const ejsSelection=[
  'import { Users } from "./user";','import express from "express";','const app = express();',
  'app.route("/profile").get(async (req,res) => {',
  '  const profile = await Users.findByPk(req.params.id);','  const saved = profile.username;',
  '  const compact = "compact.ejs";',
  '  const choice = req.query.compact ? compact : "wide.ejs";',
  '  res.render(choice, {username: saved});',
  '  res.render(flag ? "compact.ejs" : (smaller ? "wide.ejs" : "dense.ejs"), {username: saved});',
  '  res.render(flag ? "compact.ejs" : "raw.ejs", {username: saved});',
  '  res.render(flag ? "compact.ejs" : req.query.view, {username: saved});',
  '  res.render(flag ? "compact.ejs" : "missing.ejs", {username: saved});',
  '  let mutable = "compact.ejs";','  if (flag) mutable = "raw.ejs";',
  '  res.render(mutable, {username: saved});','});',
];

export const fluentSelectorControls=[
  ...routeCases.map(({id,registration,outcomes})=>{
    const source=[
      'import { Users } from "./user";','import express from "express";','const router = express.Router();',
      'function asText(req,res,next) { res.type("text/plain"); next(); }',
      'function asHtml(req,res,next) { res.type("text/html"); next(); }',
      'function skipRoute(req,res,next) { next("route"); }',
      'function pass(req,res,next) { next(); }',
      ...registration,
    ];
    const targets=outcomes.map(([name,after])=>{
      source.push(`async function ${name}(req,res) {`,
        '  const profile = await Users.findByPk(req.params.id);','  const saved = profile.username;',
        '  res.send(saved);','}');
      return ['router.ts',source.length-1,'NEEDS_REVIEW',after];
    });
    return {id:'express-'+id,entries:[...storageEntries,['repo/router.ts','0',source.join('\n')]],targets};
  }),
  {id:'finite-ejs-selection',entries:[...storageEntries,['repo/show.ts','0',ejsSelection.join('\n')],
    view('compact','<span><%= username %></span>'),
    view('wide','<main><%- include("partials/name") %></main>'),
    view('partials/name','<p>\n<%= username %>\n</p>'),
    view('dense','<div><%= username %></div>'),
    view('raw','<main><%- username %></main>'),
  ],targets:[9,10,11,12,13,16].map(line=>['show.ts',line,'NEEDS_REVIEW',line<=10 ? 'DISMISSED' : 'NEEDS_REVIEW'])},
];

const detachedRoutes=[
  {id:'created-before-middleware',lines:['const route = router.route("/profile");','router.use(asText);','route.get(show);'],
    after:'NEEDS_REVIEW'},
  {id:'created-after-middleware',lines:['router.use(asText);','const route = router.route("/profile");','route.get(show);'],
    after:'DISMISSED'},
  {id:'created-between-middleware',lines:['router.use(asText);','const route = router.route("/profile");',
    'router.use(asHtml);','route.get([pass, show]);'],after:'DISMISSED'},
  {id:'escaped-route-object',lines:['router.use(asText);','const route = router.route("/profile");',
    'registerElsewhere(route);','route.get(show);'],after:'NEEDS_REVIEW'},
  {id:'conditional-attachment',lines:['router.use(asText);','const route = router.route("/profile");',
    'if (enabled) { route.get(show); }'],after:'NEEDS_REVIEW'},
  {id:'repeated-method',lines:['router.use(asText);','const route = router.route("/profile");',
    'route.get(asHtml);','route.get(show);'],after:'NEEDS_REVIEW'},
];
const lookupSource=[
  'import { Users } from "./user";','import express from "express";','const app = express();',
  'const views = Object.freeze({compact: "compact.ejs", wide: "wide.ejs"});',
  'const unsafe = Object.freeze({compact: "compact.ejs", raw: "raw.ejs"});',
  'const unfrozen = {compact: "compact.ejs", wide: "wide.ejs"};',
  'app.get("/profile", async (req,res) => {',
  '  const profile = await Users.findByPk(req.params.id);','  const saved = profile.username;',
  '  const key = req.query.layout;','  const other = req.query.other;',
  '  const selected = typeof key === "string" && Object.hasOwn(views, key) ? views[key] : "compact.ejs";',
  '  res.render(selected, {username: saved});',
  '  if (typeof key === "string" && Object.hasOwn(views, key)) {',
  '    res.render(views[key], {username: saved});',
  '    res.render(views[other], {username: saved});','  }',
  '  res.render(views[key], {username: saved});',
  '  res.render(Object.hasOwn(views, key) ? views[key] : "compact.ejs", {username: saved});',
  '  res.render(typeof key === "string" && Object.hasOwn(unfrozen, key) ? unfrozen[key] : "compact.ejs", {username: saved});',
  '  res.render(typeof key === "string" && Object.hasOwn(unsafe, key) ? unsafe[key] : "compact.ejs", {username: saved});',
  '  if (typeof key !== "string" || !Object.hasOwn(views, key)) { return; }',
  '  res.render(views[key], {username: saved});',
  '});',
];
const tableViews=[
  view('compact','<p><%= username %></p>'),
  view('wide','<main><%- include("partials/name") %></main>'),
  view('partials/name','<span>\n<%= username %>\n</span>'),
  view('raw','<p><%- username %></p>'),
];

export const routeTableControls=[
  ...detachedRoutes.map(({id,lines,after})=>{
    const source=[
      'import { Users } from "./user";','import express from "express";','const router = express.Router();',
      'function asText(req,res,next) { res.type("text/plain"); next(); }',
      'function asHtml(req,res,next) { res.type("text/html"); next(); }','function pass(req,res,next) { next(); }',
      ...lines,
      'async function show(req,res) {',
      '  const profile = await Users.findByPk(req.params.id);','  const saved = profile.username;',
      '  res.send(saved);','}',
    ];
    return {id:'express-'+id,entries:[...storageEntries,['repo/router.ts','0',source.join('\n')]],
      targets:[['router.ts',source.length-1,'NEEDS_REVIEW',after]]};
  }),
  {id:'checked-ejs-table',entries:[...storageEntries,['repo/show.ts','0',lookupSource.join('\n')],...tableViews],
    targets:[13,15,16,18,19,20,21,23].map(line=>[
      'show.ts',line,'NEEDS_REVIEW',[13,15,23].includes(line) ? 'DISMISSED' : 'NEEDS_REVIEW'])},
  {id:'shadowed-ejs-table-check',entries:[...storageEntries,['repo/show.ts','0',[
    ...lookupSource.slice(0,3),
    'const Object = customObject;',
    ...lookupSource.slice(3,13),
    '});',
  ].join('\n')],...tableViews],targets:[['show.ts',14,'NEEDS_REVIEW','NEEDS_REVIEW']]},
];

export const missedFlowControls=[
  {id:'mongo-constructor-predicate',entries:[
    ['repo/package.json','0','{"dependencies":{"mongodb":"4.17.2"}}'],
    ['repo/dao.js','0',[
      'const Items = function(db) {','  const rows = db.collection("items");',
      '  this.search = (name) => {','    const predicate = () => {',
      '      if (name) { return {$where: `this.name === "${name}"`}; }','      return {};','    };',
      '    rows.find(predicate());','  };',
      '  this.structured = (name) => {',
      '    const predicateSafe = () => { return {name}; };',
      '    rows.find(predicateSafe());','  };','};','module.exports.Items = Items;',
    ].join('\n')],
    ['repo/route.js','0',[
      'const Items = require("./dao").Items;','function show(req,res,db) {','  const items = new Items(db);',
      '  const {name} = req.query;','  items.search(name);','  items.structured(name);','}',
    ].join('\n')],
  ],targets:[['dao.js',8,'UNFLAGGED','VERIFIED'],['dao.js',12,'UNFLAGGED','UNFLAGGED']]},
  {id:'redirect-destination',entries:[
    ['repo/route.js','0',[
      'function show(req,res) {','  res.redirect(req.query.target);','}',
      'function home(req,res) {','  res.redirect(req.query.show ? "/items" : "/");','}',
    ].join('\n')],
  ],targets:[['route.js',2,'UNFLAGGED','VERIFIED'],['route.js',5,'UNFLAGGED','DISMISSED']]},
  {id:'uploaded-deserialization-and-xml',entries:[
    ['repo/route.js','0',[
      'const serializer = require("node-serialize");','const xml = require("libxmljs");',
      'function read(req,res) {',
      '  serializer.unserialize(req.files.input.data.toString("utf8"));',
      '  const data = JSON.parse(req.files.input.data.toString("utf8"));',
      '  xml.parseXmlString(req.files.input.data.toString("utf8"), {noent:true,noblanks:true});',
      '  xml.parseXmlString(req.files.input.data.toString("utf8"), {noent:false,nonet:true});',
      '}',
    ].join('\n')],
  ],targets:[['route.js',4,'UNFLAGGED','VERIFIED'],['route.js',5,'UNFLAGGED','UNFLAGGED'],
    ['route.js',6,'UNFLAGGED','VERIFIED'],['route.js',7,'UNFLAGGED','UNFLAGGED']]},
];
