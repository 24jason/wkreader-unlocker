'use strict';
const fs=require('node:fs');
const path=require('node:path');

// 只识别可见的结构特征；不读取授权值，不联网，不代替实际导出验证。
// 按 1 MB 分块并保留重叠区，避免大文件转成单个字符串时超过 Node 字符串上限。
function scanFeatures(buffer) {
  const size=1<<20, overlap=8192;
  const state={foxit:false,legacy:false,hidden:false,attached:false,standard:false,wrapper:false,uri:null};
  let carry='';
  for(let start=0;start<buffer.length;start+=size) {
    const text=carry+buffer.toString('latin1',start,Math.min(buffer.length,start+size));
    if(!state.foxit) state.foxit=/\/Filter\s*\/FoxitConnectedPDFDRM\b/.test(text);
    if(!state.legacy) state.legacy=/TTKN\.PubSec\.s1|startrights\s+\d+,\d+/.test(text);
    if(!state.hidden) state.hidden=/HiddenInfo/.test(text);
    if(!state.attached) state.attached=/\/EmbeddedFiles\b/.test(text);
    if(!state.standard) state.standard=/\/Filter\s*\/Standard\b/.test(text);
    if(!state.wrapper) state.wrapper=/\/WrapperOffset\s+\d+/.test(text);
    if(!state.uri) {const match=/\/cDocID\s*\/URI\((https:\/\/[^)]+)\)/.exec(text);if(match) state.uri=match[1];}
    carry=text.length>overlap ? text.slice(-overlap) : text;
  }
  return state;
}
function inspectBuffer(buffer) {
  const features=scanFeatures(buffer);
  const pdf=buffer.subarray(0,1024).includes(Buffer.from('%PDF-'));
  let service='';
  if(features.uri) {try{service=new URL(features.uri).origin;}catch{}}
  let format,compatibility;
  if(features.legacy) {format='旧版 TTKN / CAJViewer 加密';compatibility='尚未支持';}
  else if(features.hidden&&features.attached) {format='含 HiddenInfo 和附件的出版社封装';compatibility='待样例适配';}
  else if(features.foxit) {
    format='Foxit ConnectedPDF DRM';
    compatibility=service==='https://cws-wkreader.sciencereading.cn' ? '属于当前适配类型，仍需实际导出验证' : '文档服务未适配';
  }
  else if(features.standard) {format='标准 PDF 密码加密';compatibility='不属于当前工具的目标格式';}
  else {format=pdf?'PDF：未识别专用加密特征':'非标准 PDF 文件头';compatibility='需要进一步检查';}
  return {format,compatibility,bytes:buffer.length,service,hasWrapper:features.wrapper,hasAttachments:features.attached,hasHiddenInfo:features.hidden};
}
if(require.main===module) {
  const files=process.argv.slice(2);
  if(!files.length) {console.log('用法：node inspect.cjs 文件.pdf [文件2.pdf ...]');process.exitCode=1;}
  for(const file of files) {
    try {console.log(JSON.stringify({file:path.basename(file),...inspectBuffer(fs.readFileSync(file))},null,2));}
    catch(e) {console.error(path.basename(file)+'：'+e.message);process.exitCode=1;}
  }
}
module.exports={inspectBuffer};
