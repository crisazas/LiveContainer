//
//  LCWebViewPrivacyHooks.m
//  LiveContainerShared
//
//  Per-container WKWebView isolation (iOS 17+ WKWebsiteDataStore.dataStoreForIdentifier
//  & proxyConfigurations) and DocumentStart WKUserScript anti-fingerprint injection.
//

@import Foundation;
@import CoreGraphics;
@import ObjectiveC;
#include <objc/message.h>
#import "../utils.h"
#import "Tweaks.h"

static BOOL gWebKitHooked = NO;
static const void *kLCScriptInjectedKey = &kLCScriptInjectedKey;
static const void *kLCProxyAppliedKey = &kLCProxyAppliedKey;

static id (*orig_WKWebsiteDataStore_defaultDataStore)(id, SEL) = NULL;
static id (*orig_WKWebsiteDataStore_nonPersistentDataStore)(id, SEL) = NULL;
static id (*orig_WKWebsiteDataStore_dataStoreForIdentifier)(id, SEL, id) = NULL;
static void *(*orig_WKWebViewConfig_init)(void *, SEL) = NULL;
static void (*orig_WKWebViewConfig_setWebsiteDataStore)(id, SEL, id) = NULL;
static void (*orig_WKWebViewConfig_setUserContentController)(id, SEL, id) = NULL;
static void (*orig_WKUserContentController_removeAllUserScripts)(id, SEL) = NULL;
static void (*orig_WKUserContentController_removeAllUserScriptsFromWorld)(id, SEL, id) = NULL;
static void (*orig_WKUserContentController_privRemoveAllForWorld)(id, SEL, id) = NULL;
static void *(*orig_WKWebView_initWithFrameConfig)(void *, SEL, CGRect, id) = NULL;
static void (*orig_WKWebView_setCustomUserAgent)(id, SEL, id) = NULL;
static id (*orig_WKWebView_loadRequest)(id, SEL, id) = NULL;
static id (*orig_WKWebView_loadHTMLString)(id, SEL, id, id) = NULL;
static id (*orig_WKWebView_reload)(id, SEL) = NULL;
static __thread BOOL gInDataStoreForIdHook = NO;

#pragma mark - Anti-Fingerprint WKUserScript Generator

static NSString *lc_escape_js_string(NSString *str) {
    if (!str) return @"";
    NSMutableString *s = [str mutableCopy];
    [s replaceOccurrencesOfString:@"\\" withString:@"\\\\" options:0 range:NSMakeRange(0, s.length)];
    [s replaceOccurrencesOfString:@"\"" withString:@"\\\"" options:0 range:NSMakeRange(0, s.length)];
    [s replaceOccurrencesOfString:@"\n" withString:@"\\n" options:0 range:NSMakeRange(0, s.length)];
    [s replaceOccurrencesOfString:@"\r" withString:@"\\r" options:0 range:NSMakeRange(0, s.length)];
    return s;
}

static NSString *lc_build_antifingerprint_js(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    NSString *ua = lc_escape_js_string(cfg.effectiveUserAgent);
    NSString *gpuName = lc_escape_js_string(cfg.gpuName.length > 0 ? cfg.gpuName : @"Apple GPU");
    NSString *lang = lc_escape_js_string(cfg.languageCode ?: @"en-US");
    NSString *baseLang = [lang componentsSeparatedByString:@"-"].firstObject ?: @"en";
    NSString *tz = lc_escape_js_string(cfg.timezoneIdentifier ?: @"UTC");
    NSInteger cores = cfg.cpuCount > 0 ? cfg.cpuCount : 6;
    NSInteger scrW = cfg.screenWidth > 0 ? cfg.screenWidth : 393;
    NSInteger scrH = cfg.screenHeight > 0 ? cfg.screenHeight : 852;
    NSInteger scrScale = cfg.screenScale > 0 ? cfg.screenScale : 3;
    uint32_t seed32 = (uint32_t)(cfg.fingerprintSeed ^ (cfg.fingerprintSeed >> 32));
    if (seed32 == 0) seed32 = 0x1337C0DE;

    BOOL spoofDevice = cfg.spoofDeviceProfile;
    BOOL spoofOSVersion = spoofDevice && cfg.systemVersion.length > 0 && ![cfg.systemVersion isEqualToString:@"auto"];
    NSString *osUnderscore = spoofOSVersion
        ? lc_escape_js_string([cfg.systemVersion stringByReplacingOccurrencesOfString:@"." withString:@"_"])
        : @"";
    BOOL spoofTZ = cfg.spoofLocaleAndTimezone;
    BOOL blockWebRTC = cfg.blockWebRTCLeak;

    return [NSString stringWithFormat:
@"(function(){"
"if(window.__lcPrivApplied)return;"
"try{Object.defineProperty(window,'__lcPrivApplied',{value:true,enumerable:false,configurable:false});}catch(e){}"
"var SEED=%u;"
"function mulberry32(a){return function(){var t=a+=0x6D2B79F5;t=Math.imul(t^t>>>15,t|1);t^=t+Math.imul(t^t>>>7,t|61);return((t^t>>>14)>>>0)/4294967296;};}"
"var origToString=Function.prototype.toString;"
"var maskedFns=new WeakMap();"
"function maskFn(fn,name){try{maskedFns.set(fn,'function '+(name||fn.name||'')+'() { [native code] }');}catch(e){}return fn;}"
"try{var hookedTS=function toString(){if(maskedFns.has(this))return maskedFns.get(this);return origToString.call(this);};maskFn(hookedTS,'toString');Function.prototype.toString=hookedTS;}catch(e){}"
"function defGetter(obj,prop,val){try{var g=maskFn(function(){return val;},'get '+prop);Object.defineProperty(obj,prop,{get:g,configurable:true});}catch(e){}}"
"var SPOOF_DEVICE=%@;"
"var SPOOF_OS=%@;"
"var SPOOF_OS_US=\"%@\";"
"var SPOOF_TZ=%@;"
"var BLOCK_WEBRTC=%@;"
"if(SPOOF_DEVICE){"
"  var np=Object.getPrototypeOf(navigator)||navigator;"
"  if(SPOOF_OS&&SPOOF_OS_US){"
"    var rawUA=navigator.userAgent||\"%@\";"
"    var ua=rawUA.replace(/CPU iPhone OS [0-9_]+/,'CPU iPhone OS '+SPOOF_OS_US);"
"    var appVer=ua.replace(/^Mozilla\\//,'');"
"    defGetter(np,'userAgent',ua);"
"    defGetter(np,'appVersion',appVer);"
"  }"
"  defGetter(np,'platform','iPhone');"
"  defGetter(np,'vendor','Apple Computer, Inc.');"
"  defGetter(np,'hardwareConcurrency',%ld);"
"  defGetter(np,'maxTouchPoints',5);"
"  defGetter(np,'webdriver',false);"
"  defGetter(np,'doNotTrack','1');"
"  var sp=Object.getPrototypeOf(screen)||screen;"
"  defGetter(sp,'width',%ld);"
"  defGetter(sp,'height',%ld);"
"  defGetter(sp,'availWidth',%ld);"
"  defGetter(sp,'availHeight',%ld);"
"  defGetter(sp,'colorDepth',24);"
"  defGetter(sp,'pixelDepth',24);"
"  defGetter(window,'devicePixelRatio',%ld);"
"}"
"if(SPOOF_TZ){"
"  var lang=\"%@\";"
"  var langs=Object.freeze([lang,\"%@\"]);"
"  var np2=Object.getPrototypeOf(navigator)||navigator;"
"  defGetter(np2,'language',lang);"
"  defGetter(np2,'languages',langs);"
"  var targetTZ=\"%@\";"
"  try{"
"    var OrigDTF=Intl.DateTimeFormat;"
"    var origResolved=OrigDTF.prototype.resolvedOptions;"
"    var PatchedDTF=function DateTimeFormat(locales,options){"
"      var opts=options?Object.assign({},options):{};"
"      if(!opts.timeZone)opts.timeZone=targetTZ;"
"      return new OrigDTF(locales||lang,opts);"
"    };"
"    PatchedDTF.prototype=OrigDTF.prototype;"
"    PatchedDTF.supportedLocalesOf=OrigDTF.supportedLocalesOf;"
"    maskFn(PatchedDTF,'DateTimeFormat');"
"    Intl.DateTimeFormat=PatchedDTF;"
"    var patchedResolved=maskFn(function resolvedOptions(){"
"      var r=origResolved.call(this);"
"      if(!r.timeZone)r.timeZone=targetTZ;"
"      return r;"
"    },'resolvedOptions');"
"    OrigDTF.prototype.resolvedOptions=patchedResolved;"
"    var origGetTZOffset=Date.prototype.getTimezoneOffset;"
"    var calcOffset=function(d){"
"      try{"
"        var fmt=new OrigDTF('en-US',{timeZone:targetTZ,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});"
"        var parts=fmt.formatToParts(d);"
"        var m={};for(var i=0;i<parts.length;i++)m[parts[i].type]=parts[i].value;"
"        var asUTC=Date.UTC(+m.year,+m.month-1,+m.day,+m.hour,+m.minute,+m.second);"
"        return Math.round((d.getTime()-asUTC)/60000);"
"      }catch(e){return origGetTZOffset.call(d);}"
"    };"
"    Date.prototype.getTimezoneOffset=maskFn(function getTimezoneOffset(){return calcOffset(this);},'getTimezoneOffset');"
"    var fmtDateParts=function(d){"
"      var f=new OrigDTF('en-US',{timeZone:targetTZ,weekday:'short',month:'short',day:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23',timeZoneName:'short'});"
"      var m={};var ps=f.formatToParts(d);for(var i=0;i<ps.length;i++)m[ps[i].type]=ps[i].value;"
"      var off=calcOffset(d);var sign=off<=0?'+':'-';var abs=Math.abs(off);"
"      var hh=String(Math.floor(abs/60)).padStart(2,'0');var mm=String(abs%60).padStart(2,'0');"
"      m.gmt='GMT'+sign+hh+mm;return m;"
"    };"
"    Date.prototype.toString=maskFn(function toString(){"
"      if(isNaN(this.getTime()))return 'Invalid Date';"
"      try{var m=fmtDateParts(this);return m.weekday+' '+m.month+' '+m.day+' '+m.year+' '+m.hour+':'+m.minute+':'+m.second+' '+m.gmt+' ('+(m.timeZoneName||targetTZ)+')';}catch(e){return '';}"
"    },'toString');"
"    Date.prototype.toTimeString=maskFn(function toTimeString(){"
"      if(isNaN(this.getTime()))return 'Invalid Date';"
"      try{var m=fmtDateParts(this);return m.hour+':'+m.minute+':'+m.second+' '+m.gmt+' ('+(m.timeZoneName||targetTZ)+')';}catch(e){return '';}"
"    },'toTimeString');"
"    Date.prototype.toDateString=maskFn(function toDateString(){"
"      if(isNaN(this.getTime()))return 'Invalid Date';"
"      try{var m=fmtDateParts(this);return m.weekday+' '+m.month+' '+m.day+' '+m.year;}catch(e){return '';}"
"    },'toDateString');"
"    var origTLS=Date.prototype.toLocaleString;"
"    Date.prototype.toLocaleString=maskFn(function toLocaleString(loc,opts){var o=opts?Object.assign({},opts):{};if(!o.timeZone)o.timeZone=targetTZ;return origTLS.call(this,loc||lang,o);},'toLocaleString');"
"    var origTLDS=Date.prototype.toLocaleDateString;"
"    Date.prototype.toLocaleDateString=maskFn(function toLocaleDateString(loc,opts){var o=opts?Object.assign({},opts):{};if(!o.timeZone)o.timeZone=targetTZ;return origTLDS.call(this,loc||lang,o);},'toLocaleDateString');"
"    var origTLTS=Date.prototype.toLocaleTimeString;"
"    Date.prototype.toLocaleTimeString=maskFn(function toLocaleTimeString(loc,opts){var o=opts?Object.assign({},opts):{};if(!o.timeZone)o.timeZone=targetTZ;return origTLTS.call(this,loc||lang,o);},'toLocaleTimeString');"
"  }catch(e){}"
"}"
// Deterministic subtle Canvas 2D noise (offscreen clone: never mutates visible canvas, stable across repeated calls)
"try{"
"  var origGID=CanvasRenderingContext2D.prototype.getImageData;"
"  var applyImgNoise=function(img,w,h){"
"    var changed=0;"
"    try{var d=img.data;var rng=mulberry32(SEED^(w*31+h*17));var step=Math.max(4,Math.floor(d.length/64)*4);"
"    for(var i=0;i<d.length;i+=step){if(d[i+3]>0){var nv=d[i]+(rng()>0.5?1:-1);d[i]=nv<0?1:(nv>255?254:nv);changed++;}}"
"    if(changed===0&&d.length>=4){for(var j=0;j<d.length;j+=4){if(d[j+3]>0){var nv2=d[j]+(rng()>0.5?1:-1);d[j]=nv2<0?1:(nv2>255?254:nv2);if(++changed>=8)break;}}}"
"    }catch(e){}"
"    return changed;"
"  };"
"  var cloneNoisedCanvas=function(src){"
"    try{"
"      if(!src||src.width<=0||src.height<=0||src.width*src.height>2097152||!document||!document.createElement)return null;"
"      var dup=document.createElement('canvas');dup.width=src.width;dup.height=src.height;"
"      var ctx=dup.getContext('2d');if(!ctx)return null;"
"      ctx.drawImage(src,0,0);"
"      var img=origGID.call(ctx,0,0,dup.width,dup.height);"
"      if(applyImgNoise(img,dup.width,dup.height)===0)return null;"
"      ctx.putImageData(img,0,0);"
"      return dup;"
"    }catch(e){return null;}"
"  };"
"  CanvasRenderingContext2D.prototype.getImageData=maskFn(function getImageData(sx,sy,sw,sh){"
"    var img=origGID.call(this,sx,sy,sw,sh);"
"    applyImgNoise(img,sw,sh);"
"    return img;"
"  },'getImageData');"
"  var origToDataURL=HTMLCanvasElement.prototype.toDataURL;"
"  HTMLCanvasElement.prototype.toDataURL=maskFn(function toDataURL(){"
"    var dup=cloneNoisedCanvas(this);"
"    return origToDataURL.apply(dup||this,arguments);"
"  },'toDataURL');"
"  var origToBlob=HTMLCanvasElement.prototype.toBlob;"
"  if(origToBlob){HTMLCanvasElement.prototype.toBlob=maskFn(function toBlob(){"
"    var dup=cloneNoisedCanvas(this);"
"    return origToBlob.apply(dup||this,arguments);"
"  },'toBlob');}"
"}catch(e){}"
// WebGL vendor/renderer, parameters, extensions, clearColor & readPixels deterministic per-container profile
"try{"
"  var GPU_NAME=\"%@\";"
"  var glRng=mulberry32(SEED^0x57EBB101);"
"  var glTexSize=(glRng()>0.5)?16384:8192;"
"  var glRbSize=(glRng()>0.5)?16384:8192;"
"  var glMaxVtxTex=(glRng()>0.5)?32:16;"
"  var glMaxTexUnits=(glRng()>0.5)?32:16;"
"  var glMaxCombUnits=glMaxVtxTex+glMaxTexUnits;"
"  var glMaxVarying=[15,30,31][Math.floor(glRng()*3)];"
"  var glMaxVtxUnif=[256,512,1024][Math.floor(glRng()*3)];"
"  var glMaxFragUnif=[256,512,1024][Math.floor(glRng()*3)];"
"  var glMaxSamples=(glRng()>0.5)?8:4;"
"  var glAliasedPoint=glTexSize===16384?511:64;"
"  var glExtDropMask=Math.floor(glRng()*16);"
"  var glClrRng=mulberry32(SEED^0xC1EA7C01);"
"  var glClrDr=(Math.floor(glClrRng()*5)-2)/255;"
"  var glClrDg=(Math.floor(glClrRng()*5)-2)/255;"
"  var glClrDb=(Math.floor(glClrRng()*5)-2)/255;"
"  if(glClrDr===0&&glClrDg===0&&glClrDb===0)glClrDg=1/255;"
"  var patchWebGL=function(proto){"
"    if(!proto)return;"
"    var origGP=proto.getParameter;"
"    if(origGP){proto.getParameter=maskFn(function getParameter(p){"
"      if(p===37445)return 'Apple Inc.';"
"      if(p===37446)return GPU_NAME;"
"      if(p===3379)return glTexSize;"
"      if(p===34024)return glRbSize;"
"      if(p===34076)return glTexSize;"
"      if(p===35660)return glMaxVtxTex;"
"      if(p===34930)return glMaxTexUnits;"
"      if(p===35661)return glMaxCombUnits;"
"      if(p===36348)return glMaxVarying;"
"      if(p===36347)return glMaxVtxUnif;"
"      if(p===36349)return glMaxFragUnif;"
"      if(p===36183)return glMaxSamples;"
"      if(p===33901)return new Float32Array([1,glAliasedPoint]);"
"      return origGP.call(this,p);"
"    },'getParameter');}"
"    var origSE=proto.getSupportedExtensions;"
"    if(origSE){proto.getSupportedExtensions=maskFn(function getSupportedExtensions(){"
"      var exts=origSE.call(this);"
"      if(!Array.isArray(exts))return exts;"
"      var opt=['WEBGL_debug_shaders','EXT_sRGB','EXT_frag_depth','EXT_shader_texture_lod'];"
"      return exts.filter(function(e){"
"        var idx=opt.indexOf(e);"
"        if(idx>=0&&((glExtDropMask>>idx)&1))return false;"
"        return true;"
"      });"
"    },'getSupportedExtensions');}"
"    var origCC=proto.clearColor;"
"    if(origCC){proto.clearColor=maskFn(function clearColor(r,g,b,a){"
"      if(a>0&&(r>0||g>0||b>0)){"
"        r=Math.max(0,Math.min(1,r+glClrDr));"
"        g=Math.max(0,Math.min(1,g+glClrDg));"
"        b=Math.max(0,Math.min(1,b+glClrDb));"
"      }"
"      return origCC.call(this,r,g,b,a);"
"    },'clearColor');}"
"    var origRP=proto.readPixels;"
"    if(origRP){proto.readPixels=maskFn(function readPixels(x,y,w,h,fmt,type,pixels){"
"      var r=origRP.apply(this,arguments);"
"      try{if(pixels&&pixels.length>=4){"
"        var rng=mulberry32(SEED^(w*13+h*7));"
"        var step=Math.max(4,Math.floor(pixels.length/32)*4);"
"        for(var i=0;i<pixels.length;i+=step){var nv=pixels[i]+(rng()>0.5?1:-1);pixels[i]=nv<0?1:(nv>255?254:nv);}"
"      }}catch(e){}"
"      return r;"
"    },'readPixels');}"
"  };"
"  if(window.WebGLRenderingContext)patchWebGL(WebGLRenderingContext.prototype);"
"  if(window.WebGL2RenderingContext)patchWebGL(WebGL2RenderingContext.prototype);"
"}catch(e){}"
// AudioContext deterministic per-container noise (AudioBuffer + copyFromChannel + AnalyserNode)
"try{"
"  var noisedAudioBufs=(typeof WeakMap==='function')?new WeakMap():null;"
"  var noiseFloatBuf=function(arr,salt){"
"    if(!arr||arr.length===0||arr.__lcNoised)return;"
"    var rng=mulberry32(SEED^salt);"
"    var stride=Math.max(1,Math.min(13,Math.floor(arr.length/256)||1));"
"    for(var i=0;i<arr.length;i+=stride){arr[i]+=((rng()-0.5)*1e-4);}"
"    try{Object.defineProperty(arr,'__lcNoised',{value:true,enumerable:false});}catch(e){}"
"  };"
"  if(window.AudioBuffer){"
"    if(AudioBuffer.prototype.getChannelData){"
"      var origGCD=AudioBuffer.prototype.getChannelData;"
"      AudioBuffer.prototype.getChannelData=maskFn(function getChannelData(ch){"
"        var arr=origGCD.call(this,ch);"
"        try{"
"          var bit=1<<(ch&30);"
"          var mask=noisedAudioBufs?(noisedAudioBufs.get(this)||0):0;"
"          if((mask&bit)===0){"
"            noiseFloatBuf(arr,(ch+1)*997^(this.length*31));"
"            if(noisedAudioBufs)noisedAudioBufs.set(this,mask|bit);"
"          }"
"        }catch(e){}"
"        return arr;"
"      },'getChannelData');"
"    }"
"    if(AudioBuffer.prototype.copyFromChannel){"
"      var origCFC=AudioBuffer.prototype.copyFromChannel;"
"      AudioBuffer.prototype.copyFromChannel=maskFn(function copyFromChannel(dest,ch,start){"
"        var r=origCFC.apply(this,arguments);"
"        try{noiseFloatBuf(dest,(ch+1)*997^((start||0)*17));}catch(e){}"
"        return r;"
"      },'copyFromChannel');"
"    }"
"  }"
"  if(window.AnalyserNode&&AnalyserNode.prototype){"
"    var origGFF=AnalyserNode.prototype.getFloatFrequencyData;"
"    if(origGFF){AnalyserNode.prototype.getFloatFrequencyData=maskFn(function getFloatFrequencyData(arr){"
"      origGFF.call(this,arr);"
"      try{var rng=mulberry32(SEED^0xA0D10F1);for(var i=0;i<arr.length;i+=4){arr[i]+=((rng()-0.5)*0.05);}}catch(e){}"
"    },'getFloatFrequencyData');}"
"    var origGBF=AnalyserNode.prototype.getByteFrequencyData;"
"    if(origGBF){AnalyserNode.prototype.getByteFrequencyData=maskFn(function getByteFrequencyData(arr){"
"      origGBF.call(this,arr);"
"      try{var rng=mulberry32(SEED^0xA0D10B1);for(var i=0;i<arr.length;i+=8){arr[i]=Math.max(0,Math.min(255,arr[i]+(rng()>0.5?1:-1)));}}catch(e){}"
"    },'getByteFrequencyData');}"
"    var origGFT=AnalyserNode.prototype.getFloatTimeDomainData;"
"    if(origGFT){AnalyserNode.prototype.getFloatTimeDomainData=maskFn(function getFloatTimeDomainData(arr){"
"      origGFT.call(this,arr);"
"      try{var rng=mulberry32(SEED^0xA0D10F2);for(var i=0;i<arr.length;i+=4){arr[i]+=((rng()-0.5)*1e-4);}}catch(e){}"
"    },'getFloatTimeDomainData');}"
"    var origGBT=AnalyserNode.prototype.getByteTimeDomainData;"
"    if(origGBT){AnalyserNode.prototype.getByteTimeDomainData=maskFn(function getByteTimeDomainData(arr){"
"      origGBT.call(this,arr);"
"      try{var rng=mulberry32(SEED^0xA0D10B2);for(var i=0;i<arr.length;i+=8){arr[i]=Math.max(0,Math.min(255,arr[i]+(rng()>0.5?1:-1)));}}catch(e){}"
"    },'getByteTimeDomainData');}"
"  }"
"}catch(e){}"
// Fonts & ClientRects deterministic per-container variance
"try{"
"  var optFonts=['calibri','cambria','consolas','inter','roboto','segoe ui','menlo','verdana','georgia','courier new','times new roman'];"
"  var fontRng=mulberry32(SEED^0xF0475EED);"
"  var blockedFonts={};"
"  var blockedCount=0;"
"  for(var fi=0;fi<optFonts.length;fi++){if(fontRng()>0.5){blockedFonts[optFonts[fi]]=true;blockedCount++;}}"
"  if(blockedCount<2){blockedFonts[optFonts[SEED%optFonts.length]]=true;blockedFonts[optFonts[(SEED>>>4)%optFonts.length]]=true;}"
"  var isFontBlocked=function(fontSpec){"
"    if(!fontSpec||typeof fontSpec!=='string')return false;"
"    var first=fontSpec.split(',')[0].replace(/['\"]/g,'').trim().toLowerCase();"
"    for(var k in blockedFonts){if(first===k||first.indexOf(k)===0)return true;}"
"    return false;"
"  };"
"  if(window.CanvasRenderingContext2D&&CanvasRenderingContext2D.prototype.measureText){"
"    var origMT=CanvasRenderingContext2D.prototype.measureText;"
"    CanvasRenderingContext2D.prototype.measureText=maskFn(function measureText(txt){"
"      var curFont=this.font||'';"
"      var swapped=false;"
"      if(curFont&&isFontBlocked(curFont.replace(/^[^a-zA-Z'\"]*\\d+(?:\\.\\d+)?(?:px|pt|em|rem|%)\\s*/,''))){"
"        var parts=curFont.split(',');"
"        if(parts.length>1){"
"          var sizeMatch=curFont.match(/^.*?\\d+(?:\\.\\d+)?(?:px|pt|em|rem|%)\\s*/);"
"          var fallback=(sizeMatch?sizeMatch[0]:'')+parts.slice(1).join(',');"
"          try{this.font=fallback;swapped=true;}catch(e){}"
"        }"
"      }"
"      var m=origMT.call(this,txt);"
"      if(swapped){try{this.font=curFont;}catch(e){}}"
"      try{"
"        var h=SEED;"
"        for(var j=0;j<curFont.length;j++)h=(Math.imul(h,31)+curFont.charCodeAt(j))>>>0;"
"        var jitter=((mulberry32(h)()-0.5)*0.08);"
"        if(!swapped&&m&&typeof m.width==='number'){"
"          var baseW=m.width;"
"          Object.defineProperty(m,'width',{get:function(){return baseW+jitter;},configurable:true});"
"        }"
"      }catch(e){}"
"      return m;"
"    },'measureText');"
"  }"
"  if(window.FontFaceSet&&FontFaceSet.prototype&&FontFaceSet.prototype.check){"
"    var origFFSC=FontFaceSet.prototype.check;"
"    FontFaceSet.prototype.check=maskFn(function check(font,text){"
"      if(typeof font==='string'&&isFontBlocked(font.replace(/^[^a-zA-Z'\"]*\\d+(?:\\.\\d+)?(?:px|pt|em|rem|%)\\s*/,'')))return false;"
"      return origFFSC.apply(this,arguments);"
"    },'check');"
"  }else if(document&&document.fonts&&typeof document.fonts.check==='function'){"
"    var origFC=document.fonts.check.bind(document.fonts);"
"    document.fonts.check=maskFn(function check(font,text){"
"      if(typeof font==='string'&&isFontBlocked(font.replace(/^[^a-zA-Z'\"]*\\d+(?:\\.\\d+)?(?:px|pt|em|rem|%)\\s*/,'')))return false;"
"      return origFC(font,text);"
"    },'check');"
"  }"
"  if(window.HTMLElement){"
"    var patchFontMetric=function(prop){"
"      var desc=Object.getOwnPropertyDescriptor(HTMLElement.prototype,prop);"
"      if(!desc||!desc.get)return;"
"      Object.defineProperty(HTMLElement.prototype,prop,{get:maskFn(function(){"
"        var v=desc.get.call(this);"
"        try{"
"          var ff=this.style&&this.style.fontFamily;"
"          if(ff&&ff.indexOf(',')!==-1&&isFontBlocked(ff)){"
"            var prev=ff;var parts=ff.split(',');this.style.fontFamily=parts.slice(1).join(',');"
"            v=desc.get.call(this);this.style.fontFamily=prev;"
"          }"
"        }catch(e){}"
"        return v;"
"      },'get '+prop),configurable:true});"
"    };"
"    patchFontMetric('offsetWidth');"
"    patchFontMetric('offsetHeight');"
"  }"
// ClientRects deterministic subpixel variance (preserves 0x0 hidden rects and DOMRect prototype)
"  var rectJitter=((mulberry32(SEED^0xC11E47)() - 0.5) * 0.0004);"
"  var jitterRect=function(r){"
"    if(!r||typeof r.width!=='number'||(r.width===0&&r.height===0))return r;"
"    try{"
"      var x=r.x+rectJitter,y=r.y+rectJitter,w=r.width+rectJitter,h=r.height+rectJitter;"
"      if(typeof DOMRect==='function')return new DOMRect(x,y,w,h);"
"      return {x:x,y:y,width:w,height:h,top:y,left:x,right:x+w,bottom:y+h,toJSON:function(){return {x:x,y:y,width:w,height:h,top:y,left:x,right:x+w,bottom:y+h};}};"
"    }catch(e){return r;}"
"  };"
"  if(window.Element&&Element.prototype.getBoundingClientRect){"
"    var origGBCR=Element.prototype.getBoundingClientRect;"
"    Element.prototype.getBoundingClientRect=maskFn(function getBoundingClientRect(){"
"      var swapped=false,prev='';"
"      try{"
"        var ff=this.style&&this.style.fontFamily;"
"        if(ff&&ff.indexOf(',')!==-1&&isFontBlocked(ff)){"
"          prev=ff;this.style.fontFamily=ff.split(',').slice(1).join(',');swapped=true;"
"        }"
"      }catch(e){}"
"      var r=origGBCR.call(this);"
"      if(swapped){try{this.style.fontFamily=prev;}catch(e){}}"
"      return jitterRect(r);"
"    },'getBoundingClientRect');"
"  }"
"  if(window.Range&&Range.prototype.getBoundingClientRect){"
"    var origRGBCR=Range.prototype.getBoundingClientRect;"
"    Range.prototype.getBoundingClientRect=maskFn(function getBoundingClientRect(){"
"      return jitterRect(origRGBCR.call(this));"
"    },'getBoundingClientRect');"
"  }"
"  if(window.OffscreenCanvas&&OffscreenCanvas.prototype.convertToBlob){"
"    var origCTB=OffscreenCanvas.prototype.convertToBlob;"
"    OffscreenCanvas.prototype.convertToBlob=maskFn(function convertToBlob(){"
"      try{"
"        var ctx=this.getContext('2d');"
"        if(ctx&&this.width>0&&this.height>0&&this.width*this.height<=2097152){"
"          var img=ctx.getImageData(0,0,this.width,this.height);"
"          applyImgNoise(img,this.width,this.height);"
"          ctx.putImageData(img,0,0);"
"        }"
"      }catch(e){}"
"      return origCTB.apply(this,arguments);"
"    },'convertToBlob');"
"  }"
"}catch(e){}"
// WebRTC local IP leak protection
"if(BLOCK_WEBRTC){"
"  try{"
"    var wrapRTC=function(OrigRTC){"
"      if(!OrigRTC)return OrigRTC;"
"      var Wrapped=function RTCPeerConnection(cfg,cons){"
"        var c=cfg?Object.assign({},cfg):{};"
"        c.iceTransportPolicy='relay';"
"        var pc=new OrigRTC(c,cons);"
"        var origAddEL=pc.addEventListener.bind(pc);"
"        pc.addEventListener=function(type,listener,opts){"
"          if(type==='icecandidate'&&typeof listener==='function'){"
"            return origAddEL(type,function(ev){"
"              if(ev&&ev.candidate&&ev.candidate.candidate&&ev.candidate.candidate.indexOf('typ relay')===-1)return;"
"              listener.call(this,ev);"
"            },opts);"
"          }"
"          return origAddEL(type,listener,opts);"
"        };"
"        var origOnIceDesc=Object.getOwnPropertyDescriptor(OrigRTC.prototype,'onicecandidate');"
"        if(origOnIceDesc&&origOnIceDesc.set){"
"          var userHandler=null;"
"          Object.defineProperty(pc,'onicecandidate',{"
"            get:function(){return userHandler;},"
"            set:function(fn){"
"              userHandler=fn;"
"              origOnIceDesc.set.call(pc,typeof fn==='function'?function(ev){"
"                if(ev&&ev.candidate&&ev.candidate.candidate&&ev.candidate.candidate.indexOf('typ relay')===-1)return;"
"                fn.call(this,ev);"
"              }:fn);"
"            },configurable:true"
"          });"
"        }"
"        return pc;"
"      };"
"      Wrapped.prototype=OrigRTC.prototype;"
"      maskFn(Wrapped,'RTCPeerConnection');"
"      return Wrapped;"
"    };"
"    if(window.RTCPeerConnection)window.RTCPeerConnection=wrapRTC(window.RTCPeerConnection);"
"    if(window.webkitRTCPeerConnection)window.webkitRTCPeerConnection=wrapRTC(window.webkitRTCPeerConnection);"
"  }catch(e){}"
"}"
"})();",
            seed32,
            spoofDevice ? @"true" : @"false",
            spoofOSVersion ? @"true" : @"false",
            osUnderscore,
            spoofTZ ? @"true" : @"false",
            blockWebRTC ? @"true" : @"false",
            ua,
            (long)cores,
            (long)scrW, (long)scrH, (long)scrW, (long)scrH, (long)scrScale,
            lang, baseLang, tz, gpuName];
}

#pragma mark - WebKit Helper Operations (dynamic ObjC calls, zero hard link)

static NSUUID *lc_derive_scoped_uuid(NSUUID *requestedUUID, NSString *containerUUIDStr) {
    NSUUID *containerUUID = [[NSUUID alloc] initWithUUIDString:containerUUIDStr ?: @""];
    if (!containerUUID) return requestedUUID;
    if (!requestedUUID) return containerUUID;

    uuid_t reqBytes = {0}, ctrBytes = {0}, outBytes = {0};
    [requestedUUID getUUIDBytes:reqBytes];
    [containerUUID getUUIDBytes:ctrBytes];
    for (int i = 0; i < 16; i++) {
        outBytes[i] = reqBytes[i] ^ ctrBytes[i];
    }
    outBytes[6] = (outBytes[6] & 0x0F) | 0x40;
    outBytes[8] = (outBytes[8] & 0x3F) | 0x80;
    return [[NSUUID alloc] initWithUUIDBytes:outBytes];
}

static void lc_apply_proxy_to_datastore(id dataStore) {
    if (!dataStore) return;
    if ([objc_getAssociatedObject(dataStore, kLCProxyAppliedKey) boolValue]) return;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled || !cfg.proxyEnabled) return;
    if (!cfg.hasActiveProxyEndpoint && !cfg.blockWithoutProxy) return;

    if (@available(iOS 17.0, *)) {
        SEL setProxySel = NSSelectorFromString(@"setProxyConfigurations:");
        if ([dataStore respondsToSelector:setProxySel]) {
            id nwProxy = LCCreateNWProxyConfigIfAvailable();
            if (nwProxy) {
                ((void (*)(id, SEL, id))objc_msgSend)(dataStore, setProxySel, @[nwProxy]);
                objc_setAssociatedObject(dataStore, kLCProxyAppliedKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            }
        }
    }
}

static id lc_get_container_datastore(Class dsClass) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    id store = nil;
    if (@available(iOS 17.0, *)) {
        if (cfg.isolateWebDataStore && cfg.webDataStoreUUID.length > 0 && orig_WKWebsiteDataStore_dataStoreForIdentifier) {
            NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:cfg.webDataStoreUUID];
            if (uuid) {
                gInDataStoreForIdHook = YES;
                store = orig_WKWebsiteDataStore_dataStoreForIdentifier(dsClass, NSSelectorFromString(@"dataStoreForIdentifier:"), uuid);
                gInDataStoreForIdHook = NO;
            }
        }
    }
    if (!store && orig_WKWebsiteDataStore_defaultDataStore) {
        store = orig_WKWebsiteDataStore_defaultDataStore(dsClass, NSSelectorFromString(@"defaultDataStore"));
    }
    if (store) {
        lc_apply_proxy_to_datastore(store);
    }
    return store;
}

static void lc_inject_user_script_into_ucc(id ucc) {
    if (!ucc) return;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled || !cfg.antiFingerprintWebView) return;

    id existingScript = objc_getAssociatedObject(ucc, kLCScriptInjectedKey);
    if (existingScript) {
        SEL scriptsSel = NSSelectorFromString(@"userScripts");
        if ([ucc respondsToSelector:scriptsSel]) {
            id scripts = ((id (*)(id, SEL))objc_msgSend)(ucc, scriptsSel);
            if ([scripts isKindOfClass:NSArray.class] && [(NSArray *)scripts containsObject:existingScript]) {
                return;
            }
        } else {
            return;
        }
    }

    Class scriptClass = objc_getClass("WKUserScript");
    if (!scriptClass) return;

    NSString *js = lc_build_antifingerprint_js();
    // WKUserScriptInjectionTimeAtDocumentStart = 0, forMainFrameOnly = NO
    void *rawAlloc = ((void *(*)(id, SEL))objc_msgSend)(scriptClass, @selector(alloc));
    SEL initSel = NSSelectorFromString(@"initWithSource:injectionTime:forMainFrameOnly:");
    void *rawScript = ((void *(*)(void *, SEL, id, NSInteger, BOOL))objc_msgSend)(rawAlloc, initSel, js, 0, NO);
    id userScript = CFBridgingRelease(rawScript);
    if (userScript) {
        SEL addSel = NSSelectorFromString(@"addUserScript:");
        if ([ucc respondsToSelector:addSel]) {
            ((void (*)(id, SEL, id))objc_msgSend)(ucc, addSel, userScript);
            objc_setAssociatedObject(ucc, kLCScriptInjectedKey, userScript, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
    }
}

static void lc_inject_user_script_into_config(id config) {
    if (!config) return;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled || !cfg.antiFingerprintWebView) return;

    SEL uccSel = NSSelectorFromString(@"userContentController");
    if (![config respondsToSelector:uccSel]) return;
    id ucc = ((id (*)(id, SEL))objc_msgSend)(config, uccSel);
    if (!ucc) {
        Class uccClass = objc_getClass("WKUserContentController");
        if (uccClass) {
            ucc = [[uccClass alloc] init];
            if (orig_WKWebViewConfig_setUserContentController) {
                orig_WKWebViewConfig_setUserContentController(config, NSSelectorFromString(@"setUserContentController:"), ucc);
            }
        }
    }
    lc_inject_user_script_into_ucc(ucc);
}

static void lc_ensure_webview_script_injected(id webView) {
    if (!webView) return;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled || !cfg.antiFingerprintWebView) return;
    SEL cfgSel = NSSelectorFromString(@"configuration");
    if (![webView respondsToSelector:cfgSel]) return;
    id config = ((id (*)(id, SEL))objc_msgSend)(webView, cfgSel);
    if (config) {
        lc_inject_user_script_into_config(config);
    }
}

#pragma mark - Hook Implementations

static id hook_WKWebsiteDataStore_defaultDataStore(id self, SEL _cmd) {
    (void)_cmd;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && (cfg.isolateWebDataStore || cfg.hasActiveProxyEndpoint || cfg.blockWithoutProxy)) {
        return lc_get_container_datastore((Class)self);
    }
    return orig_WKWebsiteDataStore_defaultDataStore ? orig_WKWebsiteDataStore_defaultDataStore(self, _cmd) : nil;
}

static id hook_WKWebsiteDataStore_nonPersistentDataStore(id self, SEL _cmd) {
    id store = orig_WKWebsiteDataStore_nonPersistentDataStore ? orig_WKWebsiteDataStore_nonPersistentDataStore(self, _cmd) : nil;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (store && cfg.enabled && (cfg.hasActiveProxyEndpoint || cfg.blockWithoutProxy)) {
        lc_apply_proxy_to_datastore(store);
    }
    return store;
}

static id hook_WKWebsiteDataStore_dataStoreForIdentifier(id self, SEL _cmd, id identifier) {
    if (gInDataStoreForIdHook) {
        return orig_WKWebsiteDataStore_dataStoreForIdentifier ? orig_WKWebsiteDataStore_dataStoreForIdentifier(self, _cmd, identifier) : nil;
    }
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    id targetId = identifier;
    if (cfg.enabled && cfg.isolateWebDataStore && [identifier isKindOfClass:NSUUID.class] && cfg.webDataStoreUUID.length > 0) {
        targetId = lc_derive_scoped_uuid((NSUUID *)identifier, cfg.webDataStoreUUID);
    }
    gInDataStoreForIdHook = YES;
    id store = orig_WKWebsiteDataStore_dataStoreForIdentifier ? orig_WKWebsiteDataStore_dataStoreForIdentifier(self, _cmd, targetId) : nil;
    gInDataStoreForIdHook = NO;
    if (store && cfg.enabled && (cfg.hasActiveProxyEndpoint || cfg.blockWithoutProxy)) {
        lc_apply_proxy_to_datastore(store);
    }
    return store;
}

static NSString *lc_rewrite_user_agent(NSString *ua) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled || !cfg.spoofDeviceProfile) return ua;
    if (ua.length == 0) return cfg.effectiveUserAgent;
    if (cfg.systemVersion.length == 0 || [cfg.systemVersion isEqualToString:@"auto"]) {
        return ua;
    }
    NSString *osUnderscore = [cfg.systemVersion stringByReplacingOccurrencesOfString:@"." withString:@"_"];
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"CPU iPhone OS [0-9_]+" options:0 error:nil];
    if (re) {
        return [re stringByReplacingMatchesInString:ua
                                            options:0
                                              range:NSMakeRange(0, ua.length)
                                       withTemplate:[NSString stringWithFormat:@"CPU iPhone OS %@", osUnderscore]];
    }
    return ua;
}

static void hook_WKWebView_setCustomUserAgent(id self, SEL _cmd, id ua) {
    id rewritten = [ua isKindOfClass:NSString.class] ? lc_rewrite_user_agent((NSString *)ua) : ua;
    if (orig_WKWebView_setCustomUserAgent) {
        orig_WKWebView_setCustomUserAgent(self, _cmd, rewritten);
    }
}

static void *hook_WKWebViewConfig_init(void *selfPtr, SEL _cmd) {
    void *rawCfg = orig_WKWebViewConfig_init ? orig_WKWebViewConfig_init(selfPtr, _cmd) : NULL;
    if (rawCfg) {
        id cfgObj = (__bridge id)rawCfg;
        LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
        if (cfg.enabled) {
            Class dsClass = objc_getClass("WKWebsiteDataStore");
            if (dsClass && (cfg.isolateWebDataStore || cfg.hasActiveProxyEndpoint || cfg.blockWithoutProxy)) {
                id ds = lc_get_container_datastore(dsClass);
                if (ds && orig_WKWebViewConfig_setWebsiteDataStore) {
                    orig_WKWebViewConfig_setWebsiteDataStore(cfgObj, NSSelectorFromString(@"setWebsiteDataStore:"), ds);
                }
            }
            if (cfg.antiFingerprintWebView) {
                lc_inject_user_script_into_config(cfgObj);
            }
        }
    }
    return rawCfg;
}

static void hook_WKWebViewConfig_setUserContentController(id self, SEL _cmd, id ucc) {
    if (orig_WKWebViewConfig_setUserContentController) {
        orig_WKWebViewConfig_setUserContentController(self, _cmd, ucc);
    }
    if (ucc) {
        lc_inject_user_script_into_ucc(ucc);
    }
}

static void hook_WKUserContentController_removeAllUserScripts(id self, SEL _cmd) {
    if (orig_WKUserContentController_removeAllUserScripts) {
        orig_WKUserContentController_removeAllUserScripts(self, _cmd);
    }
    // Re-inject immediately if Chrome/guest cleared our user script
    lc_inject_user_script_into_ucc(self);
}

static void hook_WKUserContentController_removeAllUserScriptsFromWorld(id self, SEL _cmd, id contentWorld) {
    if (orig_WKUserContentController_removeAllUserScriptsFromWorld) {
        orig_WKUserContentController_removeAllUserScriptsFromWorld(self, _cmd, contentWorld);
    }
    // Re-inject immediately if our pageWorld user script was removed
    lc_inject_user_script_into_ucc(self);
}

static void hook_WKUserContentController_privRemoveAllForWorld(id self, SEL _cmd, id contentWorld) {
    if (orig_WKUserContentController_privRemoveAllForWorld) {
        orig_WKUserContentController_privRemoveAllForWorld(self, _cmd, contentWorld);
    }
    // Re-inject immediately if our pageWorld user script was removed
    lc_inject_user_script_into_ucc(self);
}

static id hook_WKWebView_loadRequest(id self, SEL _cmd, id request) {
    lc_ensure_webview_script_injected(self);
    return orig_WKWebView_loadRequest ? orig_WKWebView_loadRequest(self, _cmd, request) : nil;
}

static id hook_WKWebView_loadHTMLString(id self, SEL _cmd, id html, id baseURL) {
    lc_ensure_webview_script_injected(self);
    return orig_WKWebView_loadHTMLString ? orig_WKWebView_loadHTMLString(self, _cmd, html, baseURL) : nil;
}

static id hook_WKWebView_reload(id self, SEL _cmd) {
    lc_ensure_webview_script_injected(self);
    return orig_WKWebView_reload ? orig_WKWebView_reload(self, _cmd) : nil;
}

static void hook_WKWebViewConfig_setWebsiteDataStore(id self, SEL _cmd, id dataStore) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && dataStore) {
        // Ensure proxy is applied even if app swaps in a nonPersistentDataStore (Incognito)
        lc_apply_proxy_to_datastore(dataStore);
    }
    if (orig_WKWebViewConfig_setWebsiteDataStore) {
        orig_WKWebViewConfig_setWebsiteDataStore(self, _cmd, dataStore);
    }
}

static void *hook_WKWebView_initWithFrameConfig(void *selfPtr, SEL _cmd, CGRect frame, id configuration) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && configuration) {
        if (cfg.antiFingerprintWebView) {
            lc_inject_user_script_into_config(configuration);
        }
        SEL dsSel = NSSelectorFromString(@"websiteDataStore");
        if ([configuration respondsToSelector:dsSel]) {
            id ds = ((id (*)(id, SEL))objc_msgSend)(configuration, dsSel);
            lc_apply_proxy_to_datastore(ds);
        }
    }
    void *rawWebView = orig_WKWebView_initWithFrameConfig ? orig_WKWebView_initWithFrameConfig(selfPtr, _cmd, frame, configuration) : NULL;
    if (rawWebView && cfg.enabled && cfg.spoofDeviceProfile &&
        cfg.systemVersion.length > 0 && ![cfg.systemVersion isEqualToString:@"auto"]) {
        id webView = (__bridge id)rawWebView;
        SEL getUASel = NSSelectorFromString(@"customUserAgent");
        SEL setUASel = NSSelectorFromString(@"setCustomUserAgent:");
        if ([webView respondsToSelector:getUASel] && [webView respondsToSelector:setUASel]) {
            NSString *existingUA = ((id (*)(id, SEL))objc_msgSend)(webView, getUASel);
            if (existingUA.length == 0) {
                ((void (*)(id, SEL, id))objc_msgSend)(webView, setUASel, cfg.effectiveUserAgent);
            }
        }
    }
    return rawWebView;
}

#pragma mark - Initialization

void LCWebViewPrivacyApplyLateClassHooks(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled) return;
    if (gWebKitHooked) return;

    Class dsClass = objc_getClass("WKWebsiteDataStore");
    Class cfgClass = objc_getClass("WKWebViewConfiguration");
    Class wvClass = objc_getClass("WKWebView");
    if (!dsClass || !cfgClass || !wvClass) return;

    gWebKitHooked = YES;

    Method mDefaultDS = class_getClassMethod(dsClass, NSSelectorFromString(@"defaultDataStore"));
    if (mDefaultDS) {
        orig_WKWebsiteDataStore_defaultDataStore = (id (*)(id, SEL))method_getImplementation(mDefaultDS);
        method_setImplementation(mDefaultDS, (IMP)hook_WKWebsiteDataStore_defaultDataStore);
    }

    Method mNonPersistDS = class_getClassMethod(dsClass, NSSelectorFromString(@"nonPersistentDataStore"));
    if (mNonPersistDS) {
        orig_WKWebsiteDataStore_nonPersistentDataStore = (id (*)(id, SEL))method_getImplementation(mNonPersistDS);
        method_setImplementation(mNonPersistDS, (IMP)hook_WKWebsiteDataStore_nonPersistentDataStore);
    }

    Method mForIdDS = class_getClassMethod(dsClass, NSSelectorFromString(@"dataStoreForIdentifier:"));
    if (mForIdDS) {
        orig_WKWebsiteDataStore_dataStoreForIdentifier = (id (*)(id, SEL, id))method_getImplementation(mForIdDS);
        method_setImplementation(mForIdDS, (IMP)hook_WKWebsiteDataStore_dataStoreForIdentifier);
    }

    Method mCfgInit = class_getInstanceMethod(cfgClass, @selector(init));
    if (mCfgInit) {
        orig_WKWebViewConfig_init = (void *(*)(void *, SEL))method_getImplementation(mCfgInit);
        method_setImplementation(mCfgInit, (IMP)hook_WKWebViewConfig_init);
    }

    Method mSetDS = class_getInstanceMethod(cfgClass, NSSelectorFromString(@"setWebsiteDataStore:"));
    if (mSetDS) {
        orig_WKWebViewConfig_setWebsiteDataStore = (void (*)(id, SEL, id))method_getImplementation(mSetDS);
        method_setImplementation(mSetDS, (IMP)hook_WKWebViewConfig_setWebsiteDataStore);
    }

    Method mSetUCC = class_getInstanceMethod(cfgClass, NSSelectorFromString(@"setUserContentController:"));
    if (mSetUCC) {
        orig_WKWebViewConfig_setUserContentController = (void (*)(id, SEL, id))method_getImplementation(mSetUCC);
        method_setImplementation(mSetUCC, (IMP)hook_WKWebViewConfig_setUserContentController);
    }

    Class uccClass = objc_getClass("WKUserContentController");
    if (uccClass) {
        Method mRmAll = class_getInstanceMethod(uccClass, NSSelectorFromString(@"removeAllUserScripts"));
        if (mRmAll) {
            orig_WKUserContentController_removeAllUserScripts = (void (*)(id, SEL))method_getImplementation(mRmAll);
            method_setImplementation(mRmAll, (IMP)hook_WKUserContentController_removeAllUserScripts);
        }
        Method mRmWorld = class_getInstanceMethod(uccClass, NSSelectorFromString(@"removeAllUserScriptsFromContentWorld:"));
        if (mRmWorld) {
            orig_WKUserContentController_removeAllUserScriptsFromWorld = (void (*)(id, SEL, id))method_getImplementation(mRmWorld);
            method_setImplementation(mRmWorld, (IMP)hook_WKUserContentController_removeAllUserScriptsFromWorld);
        }
        Method mPrivRmWorld = class_getInstanceMethod(uccClass, NSSelectorFromString(@"_removeAllUserScriptsAssociatedWithContentWorld:"));
        if (mPrivRmWorld) {
            orig_WKUserContentController_privRemoveAllForWorld = (void (*)(id, SEL, id))method_getImplementation(mPrivRmWorld);
            method_setImplementation(mPrivRmWorld, (IMP)hook_WKUserContentController_privRemoveAllForWorld);
        }
    }

    Method mWVInit = class_getInstanceMethod(wvClass, NSSelectorFromString(@"initWithFrame:configuration:"));
    if (mWVInit) {
        orig_WKWebView_initWithFrameConfig = (void *(*)(void *, SEL, CGRect, id))method_getImplementation(mWVInit);
        method_setImplementation(mWVInit, (IMP)hook_WKWebView_initWithFrameConfig);
    }

    Method mSetUA = class_getInstanceMethod(wvClass, NSSelectorFromString(@"setCustomUserAgent:"));
    if (mSetUA) {
        orig_WKWebView_setCustomUserAgent = (void (*)(id, SEL, id))method_getImplementation(mSetUA);
        method_setImplementation(mSetUA, (IMP)hook_WKWebView_setCustomUserAgent);
    }

    Method mLoadReq = class_getInstanceMethod(wvClass, NSSelectorFromString(@"loadRequest:"));
    if (mLoadReq) {
        orig_WKWebView_loadRequest = (id (*)(id, SEL, id))method_getImplementation(mLoadReq);
        method_setImplementation(mLoadReq, (IMP)hook_WKWebView_loadRequest);
    }

    Method mLoadHTML = class_getInstanceMethod(wvClass, NSSelectorFromString(@"loadHTMLString:baseURL:"));
    if (mLoadHTML) {
        orig_WKWebView_loadHTMLString = (id (*)(id, SEL, id, id))method_getImplementation(mLoadHTML);
        method_setImplementation(mLoadHTML, (IMP)hook_WKWebView_loadHTMLString);
    }

    Method mReload = class_getInstanceMethod(wvClass, NSSelectorFromString(@"reload"));
    if (mReload) {
        orig_WKWebView_reload = (id (*)(id, SEL))method_getImplementation(mReload);
        method_setImplementation(mReload, (IMP)hook_WKWebView_reload);
    }
}

void LCWebViewPrivacyHooksInit(void) {
    LCWebViewPrivacyApplyLateClassHooks();
}
