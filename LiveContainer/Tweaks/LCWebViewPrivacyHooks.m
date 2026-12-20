//
//  LCWebViewPrivacyHooks.m
//  LiveContainerShared
//
//  Per-container WKWebView isolation (iOS 17+ WKWebsiteDataStore.dataStoreForIdentifier
//  & fail-closed proxyConfigurations) and DocumentStart WKUserScript anti-fingerprint
//  injection hardened for JavaScriptCore (iOS WebKit) parity.
//

@import Foundation;
@import CoreGraphics;
@import ObjectiveC;
#include <objc/message.h>
#include <os/lock.h>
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
static os_unfair_lock gDerivedStoresLock = OS_UNFAIR_LOCK_INIT;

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
    NSString *lang = lc_escape_js_string(cfg.languageCode ?: @"en-US");
    NSString *baseLang = [lang componentsSeparatedByString:@"-"].firstObject ?: @"en";
    NSString *tz = lc_escape_js_string(cfg.timezoneIdentifier ?: @"UTC");
    uint32_t seed32 = (uint32_t)(cfg.fingerprintSeed ^ (cfg.fingerprintSeed >> 32));
    if (seed32 == 0) seed32 = 0x1337C0DE;

    BOOL spoofDevice = cfg.spoofDeviceProfile;
    BOOL spoofOSVersion = spoofDevice && cfg.systemVersion.length > 0 && ![cfg.systemVersion isEqualToString:@"auto"];
    NSString *osVerEsc = spoofOSVersion ? lc_escape_js_string(cfg.systemVersion) : @"";
    NSString *osUnderscore = spoofOSVersion
        ? lc_escape_js_string([cfg.systemVersion stringByReplacingOccurrencesOfString:@"." withString:@"_"])
        : @"";
    BOOL spoofTZ = cfg.spoofLocaleAndTimezone;
    BOOL spoofGeo = cfg.spoofLocation;
    BOOL blockWebRTC = cfg.blockWebRTCLeak;

    return [NSString stringWithFormat:
@"(function(){"
"var SEED=%u;"
"var SPOOF_OS=%@;"
"var SPOOF_OS_US=\"%@\";"
"var SPOOF_OS_VER=\"%@\";"
"var SPOOF_TZ=%@;"
"var SPOOF_GEO=%@;"
"var FAKE_LAT=%.6f;"
"var FAKE_LON=%.6f;"
"var BLOCK_WEBRTC=%@;"
"var FALLBACK_UA=\"%@\";"
"var LANG=\"%@\";"
"var BASE_LANG=\"%@\";"
"var TZ=\"%@\";"
"var appliedWins=new WeakSet();"
"function mulberry32(a){return function(){var t=a+=0x6D2B79F5;t=Math.imul(t^t>>>15,t|1);t^=t+Math.imul(t^t>>>7,t|61);return((t^t>>>14)>>>0)/4294967296;};}"
"function pixHash(x,y){var h=Math.imul(x|0,73856093)^Math.imul(y|0,19349663)^SEED;h^=h>>>16;h=Math.imul(h,0x45d9f3b);h^=h>>>16;return h>>>0;}"
"function audioDelta(ch,idx){if((idx%%11)!==0)return 0;var h=Math.imul((idx+1)|0,2654435761)^Math.imul((ch+1)|0,2246822519)^SEED;h^=h>>>15;h=Math.imul(h,0x85ebca6b);h^=h>>>13;return(((h>>>0)/4294967296)-0.5)*1e-4;}"
"function isFrac(v){return typeof v==='number'&&isFinite(v)&&Math.abs(v-Math.round(v))>1e-6;}"
"function applyToWindow(win){"
"if(!win||appliedWins.has(win))return;"
"try{appliedWins.add(win);}catch(e){return;}"
"var origToString=win.Function.prototype.toString;"
"var maskedFns=new WeakMap();"
"function maskFn(fn,name){try{maskedFns.set(fn,'function '+(name||fn.name||'')+'() {\\n    [native code]\\n}');}catch(e){}return fn;}"
"try{var hookedTS=({toString(){if(maskedFns.has(this))return maskedFns.get(this);return origToString.call(this);}}).toString;maskFn(hookedTS,'toString');Object.defineProperty(win.Function.prototype,'toString',{value:hookedTS,writable:true,enumerable:false,configurable:true});}catch(e){}"
"function defGetter(obj,prop,fn){try{var g=Object.getOwnPropertyDescriptor({get [prop](){return fn.call(this);}},prop).get;maskFn(g,'get '+prop);Object.defineProperty(obj,prop,{get:g,enumerable:true,configurable:true});}catch(e){}}"
"if(SPOOF_OS&&SPOOF_OS_US){"
"  var np=win.Navigator?win.Navigator.prototype:Object.getPrototypeOf(win.navigator);"
"  var rawUA=win.navigator.userAgent||FALLBACK_UA;"
"  var ua=rawUA.replace(/CPU iPhone OS [0-9_]+/,'CPU iPhone OS '+SPOOF_OS_US);"
"  if(SPOOF_OS_VER){ua=ua.replace(/Version\\/[0-9.]+/,'Version/'+SPOOF_OS_VER);}"
"  var appVer=ua.replace(/^Mozilla\\//,'');"
"  defGetter(np,'userAgent',function(){return ua;});"
"  defGetter(np,'appVersion',function(){return appVer;});"
"}"
"if(SPOOF_TZ){"
"  var langs=(BASE_LANG&&BASE_LANG!==LANG)?Object.freeze([LANG,BASE_LANG]):Object.freeze([LANG]);"
"  var np2=win.Navigator?win.Navigator.prototype:Object.getPrototypeOf(win.navigator);"
"  defGetter(np2,'language',function(){return LANG;});"
"  defGetter(np2,'languages',function(){return langs;});"
"  try{"
"    var isDefaultLoc=function(l){return l===undefined||(Array.isArray(l)&&l.length===0);};"
"    var OrigDTF=win.Intl.DateTimeFormat;"
"    var origResolved=OrigDTF.prototype.resolvedOptions;"
"    var PatchedDTF=new Proxy(OrigDTF,{"
"      apply:function(target,thisArg,args){var loc=isDefaultLoc(args[0])?LANG:args[0];var opts=args[1]?Object.assign({},args[1]):{};if(!opts.timeZone)opts.timeZone=TZ;return Reflect.apply(target,thisArg,[loc,opts]);},"
"      construct:function(target,args,newTarget){var loc=isDefaultLoc(args[0])?LANG:args[0];var opts=args[1]?Object.assign({},args[1]):{};if(!opts.timeZone)opts.timeZone=TZ;return Reflect.construct(target,[loc,opts],newTarget);}"
"    });"
"    maskFn(PatchedDTF,'DateTimeFormat');"
"    win.Intl.DateTimeFormat=PatchedDTF;"
"    var patchedResolved=({resolvedOptions(){var r=origResolved.call(this);if(!r.timeZone)r.timeZone=TZ;return r;}}).resolvedOptions;"
"    maskFn(patchedResolved,'resolvedOptions');"
"    OrigDTF.prototype.resolvedOptions=patchedResolved;"
"    var wrapIntlLoc=function(ctorName){"
"      try{"
"        var Orig=win.Intl&&win.Intl[ctorName];if(!Orig)return;"
"        var W=new Proxy(Orig,{"
"          apply:function(target,thisArg,args){var a=Array.prototype.slice.call(args);if(a.length===0||isDefaultLoc(a[0]))a[0]=LANG;return Reflect.apply(target,thisArg,a);},"
"          construct:function(target,args,newTarget){var a=Array.prototype.slice.call(args);if(a.length===0||isDefaultLoc(a[0]))a[0]=LANG;return Reflect.construct(target,a,newTarget);}"
"        });"
"        maskFn(W,ctorName);win.Intl[ctorName]=W;"
"      }catch(e){}"
"    };"
"    ['NumberFormat','Collator','PluralRules','DisplayNames','ListFormat','RelativeTimeFormat'].forEach(wrapIntlLoc);"
"    if(win.Number&&win.Number.prototype.toLocaleString){"
"      var origNTLS=win.Number.prototype.toLocaleString;"
"      var hNTLS=({toLocaleString(loc,opts){return origNTLS.call(this,isDefaultLoc(loc)?LANG:loc,opts);}}).toLocaleString;"
"      maskFn(hNTLS,'toLocaleString');win.Number.prototype.toLocaleString=hNTLS;"
"    }"
"    var dtfNum=new OrigDTF('en-US',{timeZone:TZ,year:'numeric',month:'2-digit',day:'2-digit',weekday:'short',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});"
"    var dtfLong=new OrigDTF('en-US',{timeZone:TZ,weekday:'short',month:'short',day:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23',timeZoneName:'long'});"
"    var wkMap={Sun:0,Mon:1,Tue:2,Wed:3,Thu:4,Fri:5,Sat:6};"
"    var getTZParts=function(d){"
"      var ps=dtfNum.formatToParts(d);var m={};"
"      for(var i=0;i<ps.length;i++)m[ps[i].type]=ps[i].value;"
"      var hr=+m.hour;if(hr===24)hr=0;"
"      return {y:+m.year,mo:+m.month-1,d:+m.day,w:(wkMap[m.weekday]!==undefined?wkMap[m.weekday]:0),h:hr,mi:+m.minute,s:+m.second};"
"    };"
"    var origGetTZOffset=win.Date.prototype.getTimezoneOffset;"
"    var calcOffset=function(d){"
"      try{if(isNaN(d.getTime()))return NaN;var p=getTZParts(d);var asUTC=win.Date.UTC(p.y,p.mo,p.d,p.h,p.mi,p.s);return Math.round((d.getTime()-asUTC)/60000)||0;}"
"      catch(e){return origGetTZOffset.call(d);}"
"    };"
"    var patchDateFn=function(name,fn){var m=({[name](){return fn.apply(this,arguments);}})[name];maskFn(m,name);win.Date.prototype[name]=m;};"
"    patchDateFn('getTimezoneOffset',function(){return calcOffset(this);});"
"    patchDateFn('getFullYear',function(){return isNaN(this.getTime())?NaN:getTZParts(this).y;});"
"    patchDateFn('getMonth',function(){return isNaN(this.getTime())?NaN:getTZParts(this).mo;});"
"    patchDateFn('getDate',function(){return isNaN(this.getTime())?NaN:getTZParts(this).d;});"
"    patchDateFn('getDay',function(){return isNaN(this.getTime())?NaN:getTZParts(this).w;});"
"    patchDateFn('getHours',function(){return isNaN(this.getTime())?NaN:getTZParts(this).h;});"
"    patchDateFn('getMinutes',function(){return isNaN(this.getTime())?NaN:getTZParts(this).mi;});"
"    patchDateFn('getSeconds',function(){return isNaN(this.getTime())?NaN:getTZParts(this).s;});"
"    var fmtDateParts=function(d){"
"      var ps=dtfLong.formatToParts(d);var m={};for(var i=0;i<ps.length;i++)m[ps[i].type]=ps[i].value;"
"      if(m.hour==='24')m.hour='00';"
"      var off=calcOffset(d);var sign=off<=0?'+':'-';var abs=Math.abs(off);"
"      var hh=String(Math.floor(abs/60)).padStart(2,'0');var mm=String(abs%%60).padStart(2,'0');"
"      m.gmt='GMT'+sign+hh+mm;return m;"
"    };"
"    patchDateFn('toString',function(){if(isNaN(this.getTime()))return 'Invalid Date';try{var m=fmtDateParts(this);return m.weekday+' '+m.month+' '+m.day+' '+m.year+' '+m.hour+':'+m.minute+':'+m.second+' '+m.gmt+' ('+(m.timeZoneName||TZ)+')';}catch(e){return '';}});"
"    patchDateFn('toTimeString',function(){if(isNaN(this.getTime()))return 'Invalid Date';try{var m=fmtDateParts(this);return m.hour+':'+m.minute+':'+m.second+' '+m.gmt+' ('+(m.timeZoneName||TZ)+')';}catch(e){return '';}});"
"    patchDateFn('toDateString',function(){if(isNaN(this.getTime()))return 'Invalid Date';try{var m=fmtDateParts(this);return m.weekday+' '+m.month+' '+m.day+' '+m.year;}catch(e){return '';}});"
"    var origTLS=win.Date.prototype.toLocaleString;"
"    patchDateFn('toLocaleString',function(loc,opts){var o=opts?Object.assign({},opts):{};if(!o.timeZone)o.timeZone=TZ;return origTLS.call(this,isDefaultLoc(loc)?LANG:loc,o);});"
"    var origTLDS=win.Date.prototype.toLocaleDateString;"
"    patchDateFn('toLocaleDateString',function(loc,opts){var o=opts?Object.assign({},opts):{};if(!o.timeZone)o.timeZone=TZ;return origTLDS.call(this,isDefaultLoc(loc)?LANG:loc,o);});"
"    var origTLTS=win.Date.prototype.toLocaleTimeString;"
"    patchDateFn('toLocaleTimeString',function(loc,opts){var o=opts?Object.assign({},opts):{};if(!o.timeZone)o.timeZone=TZ;return origTLTS.call(this,isDefaultLoc(loc)?LANG:loc,o);});"
"  }catch(e){}"
"}"
"if(SPOOF_GEO){"
"  try{"
"    var geoProto=win.Geolocation?win.Geolocation.prototype:(win.navigator&&win.navigator.geolocation?Object.getPrototypeOf(win.navigator.geolocation):null);"
"    if(geoProto){"
"      var makePos=function(){"
"        var r=mulberry32((SEED^(Date.now()>>>10))>>>0);"
"        var lat=FAKE_LAT+(r()-0.5)*0.00008;var lon=FAKE_LON+(r()-0.5)*0.00008;"
"        var acc=7.5+r()*8.0;var alt=14.0+(SEED%%34)+(r()-0.5)*2.0;"
"        return {coords:{latitude:lat,longitude:lon,altitude:alt,accuracy:acc,altitudeAccuracy:5.0+r()*5.0,heading:null,speed:null},timestamp:Date.now()};"
"      };"
"      var gcp=({getCurrentPosition(ok,err,opts){if(typeof ok==='function'){win.setTimeout(function(){try{ok(makePos());}catch(e){}},20);}}}).getCurrentPosition;"
"      maskFn(gcp,'getCurrentPosition');"
"      geoProto.getCurrentPosition=gcp;"
"      var wid=1;var wp=({watchPosition(ok,err,opts){var id=wid++;if(typeof ok==='function'){win.setTimeout(function(){try{ok(makePos());}catch(e){}},20);}return id;}}).watchPosition;"
"      maskFn(wp,'watchPosition');"
"      geoProto.watchPosition=wp;"
"      var cw=({clearWatch(id){}}).clearWatch;maskFn(cw,'clearWatch');geoProto.clearWatch=cw;"
"    }"
"  }catch(e){}"
"}"
"try{"
"  var applyImgNoise=function(img,sx,sy,fallback){"
"    var changed=0;"
"    try{"
"      var d=img.data;var w=img.width;var h=img.height;var ox=sx|0;var oy=sy|0;"
"      for(var y=0;y<h;y++){"
"        var row=y*w;"
"        for(var x=0;x<w;x++){"
"          var hv=pixHash(ox+x,oy+y);"
"          if((hv&31)===0){"
"            var idx=(row+x)*4;"
"            if(d[idx+3]>0){"
"              var nv=d[idx]+((hv&32)?1:-1);"
"              d[idx]=nv<0?1:(nv>255?254:nv);"
"              changed++;"
"            }"
"          }"
"        }"
"      }"
"      if(fallback&&changed===0&&d.length>=4){"
"        for(var j=0;j<d.length;j+=4){"
"          if(d[j+3]>0){"
"            var px=(j>>2)%%w;var py=Math.floor((j>>2)/w);"
"            var hv2=pixHash(ox+px,oy+py);"
"            var nv2=d[j]+((hv2&1)?1:-1);"
"            d[j]=nv2<0?1:(nv2>255?254:nv2);"
"            if(++changed>=4)break;"
"          }"
"        }"
"      }"
"    }catch(e){}"
"    return changed;"
"  };"
"  if(win.CanvasRenderingContext2D&&win.CanvasRenderingContext2D.prototype.getImageData){"
"    var origGID=win.CanvasRenderingContext2D.prototype.getImageData;"
"    var hookedGID=({getImageData(sx,sy,sw,sh){var img=origGID.call(this,sx,sy,sw,sh);applyImgNoise(img,sx,sy,false);return img;}}).getImageData;"
"    maskFn(hookedGID,'getImageData');"
"    win.CanvasRenderingContext2D.prototype.getImageData=hookedGID;"
"    var cloneNoisedCanvas=function(src){"
"      try{"
"        if(!src||src.width<=0||src.height<=0||src.width*src.height>2097152||!win.document||!win.document.createElement)return null;"
"        var dup=win.document.createElement('canvas');dup.width=src.width;dup.height=src.height;"
"        var ctx=dup.getContext('2d');if(!ctx)return null;"
"        ctx.drawImage(src,0,0);"
"        var img=origGID.call(ctx,0,0,dup.width,dup.height);"
"        if(applyImgNoise(img,0,0,true)===0)return null;"
"        ctx.putImageData(img,0,0);"
"        return dup;"
"      }catch(e){return null;}"
"    };"
"    var origToDataURL=win.HTMLCanvasElement.prototype.toDataURL;"
"    var hookedTDU=({toDataURL(){var dup=cloneNoisedCanvas(this);return origToDataURL.apply(dup||this,arguments);}}).toDataURL;"
"    maskFn(hookedTDU,'toDataURL');"
"    win.HTMLCanvasElement.prototype.toDataURL=hookedTDU;"
"    var origToBlob=win.HTMLCanvasElement.prototype.toBlob;"
"    if(origToBlob){"
"      var hookedTB=({toBlob(){var dup=cloneNoisedCanvas(this);return origToBlob.apply(dup||this,arguments);}}).toBlob;"
"      maskFn(hookedTB,'toBlob');"
"      win.HTMLCanvasElement.prototype.toBlob=hookedTB;"
"    }"
"  }"
"  if(win.OffscreenCanvasRenderingContext2D&&win.OffscreenCanvasRenderingContext2D.prototype.getImageData){"
"    var origOGID=win.OffscreenCanvasRenderingContext2D.prototype.getImageData;"
"    var hookedOGID=({getImageData(sx,sy,sw,sh){var img=origOGID.call(this,sx,sy,sw,sh);applyImgNoise(img,sx,sy,false);return img;}}).getImageData;"
"    maskFn(hookedOGID,'getImageData');"
"    win.OffscreenCanvasRenderingContext2D.prototype.getImageData=hookedOGID;"
"    if(win.OffscreenCanvas&&win.OffscreenCanvas.prototype.convertToBlob){"
"      var origCTB=win.OffscreenCanvas.prototype.convertToBlob;"
"      var hookedCTB=({convertToBlob(){"
"        try{"
"          if(this.width>0&&this.height>0&&this.width*this.height<=2097152){"
"            var dup=new win.OffscreenCanvas(this.width,this.height);"
"            var dctx=dup.getContext('2d');"
"            if(dctx){dctx.drawImage(this,0,0);var img=origOGID.call(dctx,0,0,dup.width,dup.height);if(applyImgNoise(img,0,0,true)>0){dctx.putImageData(img,0,0);return origCTB.apply(dup,arguments);}}"
"          }"
"        }catch(e){}"
"        return origCTB.apply(this,arguments);"
"      }}).convertToBlob;"
"      maskFn(hookedCTB,'convertToBlob');"
"      win.OffscreenCanvas.prototype.convertToBlob=hookedCTB;"
"    }"
"  }"
"}catch(e){}"
"try{"
"  var patchWebGL=function(proto){"
"    if(!proto)return;"
"    var origGP=proto.getParameter;"
"    if(origGP){"
"      var hookedGP=({getParameter(p){if(p===37445)return 'Apple Inc.';if(p===37446)return 'Apple GPU';return origGP.call(this,p);}}).getParameter;"
"      maskFn(hookedGP,'getParameter');"
"      proto.getParameter=hookedGP;"
"    }"
"    var origRP=proto.readPixels;"
"    if(origRP){"
"      var hookedRP=({readPixels(x,y,w,h,fmt,type,pixels){"
"        var r=origRP.apply(this,arguments);"
"        try{"
"          if(pixels&&(pixels instanceof win.Uint8Array||pixels instanceof win.Uint8ClampedArray)&&pixels.length>=4){"
"            var step=Math.max(4,Math.floor(pixels.length/32)*4);"
"            for(var i=0;i<pixels.length;i+=step){var hv=pixHash((x|0)+(i>>2),y|0);var nv=pixels[i]+((hv&1)?1:-1);pixels[i]=nv<0?1:(nv>255?254:nv);}"
"          }"
"        }catch(e){}"
"        return r;"
"      }}).readPixels;"
"      maskFn(hookedRP,'readPixels');"
"      proto.readPixels=hookedRP;"
"    }"
"  };"
"  if(win.WebGLRenderingContext)patchWebGL(win.WebGLRenderingContext.prototype);"
"  if(win.WebGL2RenderingContext)patchWebGL(win.WebGL2RenderingContext.prototype);"
"}catch(e){}"
"try{"
"  var noisedAudioBufs=new WeakMap();"
"  if(win.AudioBuffer){"
"    if(win.AudioBuffer.prototype.getChannelData){"
"      var origGCD=win.AudioBuffer.prototype.getChannelData;"
"      var hookedGCD=({getChannelData(ch){"
"        var arr=origGCD.call(this,ch);"
"        try{"
"          var bit=1<<(ch&30);var mask=noisedAudioBufs.get(this)||0;"
"          if((mask&bit)===0){"
"            for(var i=0;i<arr.length;i+=11){arr[i]+=audioDelta(ch,i);}"
"            noisedAudioBufs.set(this,mask|bit);"
"          }"
"        }catch(e){}"
"        return arr;"
"      }}).getChannelData;"
"      maskFn(hookedGCD,'getChannelData');"
"      win.AudioBuffer.prototype.getChannelData=hookedGCD;"
"    }"
"    if(win.AudioBuffer.prototype.copyFromChannel){"
"      var origCFC=win.AudioBuffer.prototype.copyFromChannel;"
"      var hookedCFC=({copyFromChannel(dest,ch,start){"
"        var r=origCFC.apply(this,arguments);"
"        try{"
"          var bit=1<<(ch&30);var mask=noisedAudioBufs.get(this)||0;"
"          if((mask&bit)===0&&dest&&dest.length>0){"
"            var off=start|0;"
"            for(var i=0;i<dest.length;i++){var d=audioDelta(ch,off+i);if(d!==0)dest[i]+=d;}"
"          }"
"        }catch(e){}"
"        return r;"
"      }}).copyFromChannel;"
"      maskFn(hookedCFC,'copyFromChannel');"
"      win.AudioBuffer.prototype.copyFromChannel=hookedCFC;"
"    }"
"  }"
"  if(win.AnalyserNode&&win.AnalyserNode.prototype){"
"    var origGFF=win.AnalyserNode.prototype.getFloatFrequencyData;"
"    if(origGFF){var hGFF=({getFloatFrequencyData(arr){origGFF.call(this,arr);try{var rng=mulberry32(SEED^0xA0D10F1);for(var i=0;i<arr.length;i+=4){arr[i]+=((rng()-0.5)*0.05);}}catch(e){}}}).getFloatFrequencyData;maskFn(hGFF,'getFloatFrequencyData');win.AnalyserNode.prototype.getFloatFrequencyData=hGFF;}"
"    var origGBF=win.AnalyserNode.prototype.getByteFrequencyData;"
"    if(origGBF){var hGBF=({getByteFrequencyData(arr){origGBF.call(this,arr);try{var rng=mulberry32(SEED^0xA0D10B1);for(var i=0;i<arr.length;i+=8){arr[i]=Math.max(0,Math.min(255,arr[i]+(rng()>0.5?1:-1)));}}catch(e){}}}).getByteFrequencyData;maskFn(hGBF,'getByteFrequencyData');win.AnalyserNode.prototype.getByteFrequencyData=hGBF;}"
"    var origGFT=win.AnalyserNode.prototype.getFloatTimeDomainData;"
"    if(origGFT){var hGFT=({getFloatTimeDomainData(arr){origGFT.call(this,arr);try{var rng=mulberry32(SEED^0xA0D10F2);for(var i=0;i<arr.length;i+=4){arr[i]+=((rng()-0.5)*1e-4);}}catch(e){}}}).getFloatTimeDomainData;maskFn(hGFT,'getFloatTimeDomainData');win.AnalyserNode.prototype.getFloatTimeDomainData=hGFT;}"
"    var origGBT=win.AnalyserNode.prototype.getByteTimeDomainData;"
"    if(origGBT){var hGBT=({getByteTimeDomainData(arr){origGBT.call(this,arr);try{var rng=mulberry32(SEED^0xA0D10B2);for(var i=0;i<arr.length;i+=8){arr[i]=Math.max(0,Math.min(255,arr[i]+(rng()>0.5?1:-1)));}}catch(e){}}}).getByteTimeDomainData;maskFn(hGBT,'getByteTimeDomainData');win.AnalyserNode.prototype.getByteTimeDomainData=hGBT;}"
"  }"
"}catch(e){}"
"try{"
"  var rectRng=mulberry32(SEED^0xC11E47);"
"  var mkJit=function(){var m=0.00004+rectRng()*0.00024;return rectRng()<0.5?-m:m;};"
"  var rectJitterW=mkJit(),rectJitterH=mkJit();"
"  var jitterRect=function(r){"
"    if(!r||typeof r.width!=='number'||(r.width===0&&r.height===0))return r;"
"    var fw=isFrac(r.width),fh=isFrac(r.height);"
"    if(!fw&&!fh)return r;"
"    try{"
"      var x=r.x,y=r.y;"
"      var w=fw?Math.fround(r.width+rectJitterW):r.width;"
"      var h=fh?Math.fround(r.height+rectJitterH):r.height;"
"      if(typeof win.DOMRect==='function')return new win.DOMRect(x,y,w,h);"
"      return {x:x,y:y,width:w,height:h,top:y,left:x,right:x+w,bottom:y+h,toJSON:function(){return {x:x,y:y,width:w,height:h,top:y,left:x,right:x+w,bottom:y+h};}};"
"    }catch(e){return r;}"
"  };"
"  var jitterRectList=function(list){"
"    if(!list||typeof list.length!=='number')return list;"
"    try{"
"      var anyFrac=false;"
"      for(var k=0;k<list.length;k++){var li=list[k];if(li&&(isFrac(li.width)||isFrac(li.height))){anyFrac=true;break;}}"
"      if(!anyFrac)return list;"
"      var out=[];for(var i=0;i<list.length;i++)out.push(jitterRect(list[i]));"
"      out.item=maskFn(({item(idx){return out[idx]||null;}}).item,'item');"
"      if(typeof Symbol==='function'&&Symbol.toStringTag){Object.defineProperty(out,Symbol.toStringTag,{value:'DOMRectList',configurable:true});}"
"      return out;"
"    }catch(e){return list;}"
"  };"
"  if(win.Element&&win.Element.prototype.getBoundingClientRect){"
"    var origGBCR=win.Element.prototype.getBoundingClientRect;"
"    var hGBCR=({getBoundingClientRect(){return jitterRect(origGBCR.call(this));}}).getBoundingClientRect;"
"    maskFn(hGBCR,'getBoundingClientRect');"
"    win.Element.prototype.getBoundingClientRect=hGBCR;"
"  }"
"  if(win.Element&&win.Element.prototype.getClientRects){"
"    var origGCR=win.Element.prototype.getClientRects;"
"    var hGCR=({getClientRects(){return jitterRectList(origGCR.call(this));}}).getClientRects;"
"    maskFn(hGCR,'getClientRects');"
"    win.Element.prototype.getClientRects=hGCR;"
"  }"
"  if(win.Range&&win.Range.prototype.getBoundingClientRect){"
"    var origRGBCR=win.Range.prototype.getBoundingClientRect;"
"    var hRGBCR=({getBoundingClientRect(){return jitterRect(origRGBCR.call(this));}}).getBoundingClientRect;"
"    maskFn(hRGBCR,'getBoundingClientRect');"
"    win.Range.prototype.getBoundingClientRect=hRGBCR;"
"  }"
"  if(win.Range&&win.Range.prototype.getClientRects){"
"    var origRGCR=win.Range.prototype.getClientRects;"
"    var hRGCR=({getClientRects(){return jitterRectList(origRGCR.call(this));}}).getClientRects;"
"    maskFn(hRGCR,'getClientRects');"
"    win.Range.prototype.getClientRects=hRGCR;"
"  }"
"  if(win.CanvasRenderingContext2D&&win.CanvasRenderingContext2D.prototype.measureText){"
"    var origMT=win.CanvasRenderingContext2D.prototype.measureText;"
"    var hMT=({measureText(txt){"
"      var m=origMT.call(this,txt);"
"      try{"
"        if(m&&typeof m.width==='number'&&m.width>0&&isFrac(m.width)){"
"          var f=this.font||'';var h=SEED;"
"          for(var j=0;j<f.length;j++)h=(Math.imul(h,31)+f.charCodeAt(j))>>>0;"
"          var rmt=mulberry32(h);"
"          var dj=(rmt()<0.5?-1:1)*(0.0005+rmt()*0.0035);"
"          var bw=m.width;"
"          var nw=Math.fround(bw+dj);"
"          var actualDelta=nw-bw;"
"          if(actualDelta!==0){"
"            defGetter(m,'width',function(){return nw;});"
"            if(typeof m.actualBoundingBoxRight==='number'&&m.actualBoundingBoxRight>0){"
"              var nabr=Math.fround(m.actualBoundingBoxRight+actualDelta);"
"              defGetter(m,'actualBoundingBoxRight',function(){return nabr;});"
"            }"
"          }"
"        }"
"      }catch(e){}"
"      return m;"
"    }}).measureText;"
"    maskFn(hMT,'measureText');"
"    win.CanvasRenderingContext2D.prototype.measureText=hMT;"
"  }"
"}catch(e){}"
"try{"
"  if(win.StorageManager&&win.StorageManager.prototype&&win.StorageManager.prototype.estimate){"
"    var origEst=win.StorageManager.prototype.estimate;"
"    var estRng=mulberry32(SEED^0x570AA6E);"
"    var estFactor=0.68+estRng()*0.64;"
"    var hEst=({estimate(){"
"      return origEst.call(this).then(function(res){"
"        try{"
"          if(res&&typeof res.quota==='number'&&res.quota>2147483648){"
"            var usage=typeof res.usage==='number'?res.usage:0;"
"            var minQ=Math.max(2147483648,usage*4);"
"            var adj=Math.round((res.quota*estFactor)/1048576)*1048576;"
"            if(adj<minQ)adj=minQ;"
"            return Object.assign({},res,{quota:adj});"
"          }"
"        }catch(e){}"
"        return res;"
"      });"
"    }}).estimate;"
"    maskFn(hEst,'estimate');"
"    win.StorageManager.prototype.estimate=hEst;"
"  }"
"}catch(e){}"
"if(BLOCK_WEBRTC){"
"  try{"
"    var wrapRTC=function(OrigRTC){"
"      if(!OrigRTC)return OrigRTC;"
"      var Wrapped=new Proxy(OrigRTC,{"
"        construct:function(target,args,newTarget){"
"          var c=args[0]?Object.assign({},args[0]):{};"
"          c.iceTransportPolicy='relay';"
"          var pc=Reflect.construct(target,[c,args[1]],newTarget);"
"          var origAddEL=pc.addEventListener.bind(pc);"
"          var hAddEL=({addEventListener(type,listener,opts){"
"            if(type==='icecandidate'&&typeof listener==='function'){"
"              return origAddEL(type,function(ev){if(ev&&ev.candidate&&ev.candidate.candidate&&ev.candidate.candidate.indexOf('typ relay')===-1)return;listener.call(this,ev);},opts);"
"            }"
"            return origAddEL(type,listener,opts);"
"          }}).addEventListener;"
"          maskFn(hAddEL,'addEventListener');"
"          Object.defineProperty(pc,'addEventListener',{value:hAddEL,writable:true,enumerable:false,configurable:true});"
"          var origOnIceDesc=Object.getOwnPropertyDescriptor(OrigRTC.prototype,'onicecandidate');"
"          if(origOnIceDesc&&origOnIceDesc.set){"
"            var userHandler=null;"
"            var iceDesc=Object.getOwnPropertyDescriptor({get onicecandidate(){return userHandler;},set onicecandidate(fn){userHandler=fn;origOnIceDesc.set.call(pc,typeof fn==='function'?function(ev){if(ev&&ev.candidate&&ev.candidate.candidate&&ev.candidate.candidate.indexOf('typ relay')===-1)return;fn.call(this,ev);}:fn);}},'onicecandidate');"
"            maskFn(iceDesc.get,'get onicecandidate');"
"            maskFn(iceDesc.set,'set onicecandidate');"
"            Object.defineProperty(pc,'onicecandidate',{get:iceDesc.get,set:iceDesc.set,enumerable:true,configurable:true});"
"          }"
"          return pc;"
"        }"
"      });"
"      maskFn(Wrapped,'RTCPeerConnection');"
"      return Wrapped;"
"    };"
"    if(win.RTCPeerConnection)win.RTCPeerConnection=wrapRTC(win.RTCPeerConnection);"
"    if(win.webkitRTCPeerConnection)win.webkitRTCPeerConnection=wrapRTC(win.webkitRTCPeerConnection);"
"  }catch(e){}"
"}"
"try{"
"  if(win.HTMLIFrameElement&&win.HTMLIFrameElement.prototype){"
"    var cwDesc=Object.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype,'contentWindow');"
"    if(cwDesc&&cwDesc.get){"
"      defGetter(win.HTMLIFrameElement.prototype,'contentWindow',function(){var cw=cwDesc.get.call(this);try{if(cw&&cw!==win)applyToWindow(cw);}catch(e){}return cw;});"
"    }"
"    var cdDesc=Object.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype,'contentDocument');"
"    if(cdDesc&&cdDesc.get){"
"      defGetter(win.HTMLIFrameElement.prototype,'contentDocument',function(){var cd=cdDesc.get.call(this);try{if(cd&&cd.defaultView&&cd.defaultView!==win)applyToWindow(cd.defaultView);}catch(e){}return cd;});"
"    }"
"  }"
"}catch(e){}"
"}"
"applyToWindow(window);"
"})();",
            seed32,
            spoofOSVersion ? @"true" : @"false",
            osUnderscore,
            osVerEsc,
            spoofTZ ? @"true" : @"false",
            spoofGeo ? @"true" : @"false",
            cfg.fakeLatitude,
            cfg.fakeLongitude,
            blockWebRTC ? @"true" : @"false",
            ua,
            lang, baseLang, tz];
}

#pragma mark - WebKit Helper Operations (dynamic ObjC calls, zero hard link)

static void lc_record_derived_datastore_uuid(NSUUID *uuid) {
    if (!uuid) return;
    NSString *uuidStr = uuid.UUIDString;
    if (uuidStr.length == 0) return;

    const char *homeEnv = getenv("HOME");
    if (!homeEnv || homeEnv[0] == '\0') return;
    NSString *listPath = [@(homeEnv) stringByAppendingPathComponent:@"LCWebDataStores.plist"];

    os_unfair_lock_lock(&gDerivedStoresLock);
    NSMutableArray<NSString *> *list = [NSMutableArray arrayWithContentsOfFile:listPath] ?: [NSMutableArray array];
    if (![list containsObject:uuidStr]) {
        [list addObject:uuidStr];
        [list writeToFile:listPath atomically:YES];
    }
    os_unfair_lock_unlock(&gDerivedStoresLock);
}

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
    NSUUID *derived = [[NSUUID alloc] initWithUUIDBytes:outBytes];
    lc_record_derived_datastore_uuid(derived);
    return derived;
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
    NSString *out = ua;
    NSString *osUnderscore = [cfg.systemVersion stringByReplacingOccurrencesOfString:@"." withString:@"_"];
    NSRegularExpression *reOS = [NSRegularExpression regularExpressionWithPattern:@"CPU iPhone OS [0-9_]+" options:0 error:nil];
    if (reOS) {
        out = [reOS stringByReplacingMatchesInString:out
                                             options:0
                                               range:NSMakeRange(0, out.length)
                                        withTemplate:[NSString stringWithFormat:@"CPU iPhone OS %@", osUnderscore]];
    }
    NSRegularExpression *reVer = [NSRegularExpression regularExpressionWithPattern:@"Version/[0-9.]+" options:0 error:nil];
    if (reVer) {
        out = [reVer stringByReplacingMatchesInString:out
                                              options:0
                                                range:NSMakeRange(0, out.length)
                                         withTemplate:[NSString stringWithFormat:@"Version/%@", cfg.systemVersion]];
    }
    return out;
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
    lc_inject_user_script_into_ucc(self);
}

static void hook_WKUserContentController_removeAllUserScriptsFromWorld(id self, SEL _cmd, id contentWorld) {
    if (orig_WKUserContentController_removeAllUserScriptsFromWorld) {
        orig_WKUserContentController_removeAllUserScriptsFromWorld(self, _cmd, contentWorld);
    }
    lc_inject_user_script_into_ucc(self);
}

static void hook_WKUserContentController_privRemoveAllForWorld(id self, SEL _cmd, id contentWorld) {
    if (orig_WKUserContentController_privRemoveAllForWorld) {
        orig_WKUserContentController_privRemoveAllForWorld(self, _cmd, contentWorld);
    }
    lc_inject_user_script_into_ucc(self);
}

static id hook_WKWebView_loadRequest(id self, SEL _cmd, id request) {
    lc_ensure_webview_script_injected(self);
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    id finalReq = request;
    if (cfg.enabled && cfg.spoofLocaleAndTimezone && cfg.languageCode.length > 0 &&
        [request isKindOfClass:NSURLRequest.class]) {
        NSURLRequest *urlReq = (NSURLRequest *)request;
        NSString *scheme = urlReq.URL.scheme.lowercaseString;
        if (([scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"]) &&
            ![urlReq valueForHTTPHeaderField:@"Accept-Language"]) {
            NSMutableURLRequest *mut = [urlReq mutableCopy];
            NSString *base = [cfg.languageCode componentsSeparatedByString:@"-"].firstObject;
            NSString *acceptLang = (base.length > 0 && ![base isEqualToString:cfg.languageCode])
                ? [NSString stringWithFormat:@"%@,%@;q=0.9", cfg.languageCode, base]
                : cfg.languageCode;
            [mut setValue:acceptLang forHTTPHeaderField:@"Accept-Language"];
            finalReq = mut;
        }
    }
    return orig_WKWebView_loadRequest ? orig_WKWebView_loadRequest(self, _cmd, finalReq) : nil;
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
        lc_apply_proxy_to_datastore(dataStore);
    }
    if (orig_WKWebViewConfig_setWebsiteDataStore) {
        orig_WKWebViewConfig_setWebsiteDataStore(self, _cmd, dataStore);
    }
}

static void *hook_WKWebView_initWithFrameConfig(void *selfPtr, SEL _cmd, CGRect frame, id configuration) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    NSString *appNameSuffix = nil;
    if (cfg.enabled && configuration) {
        if (cfg.antiFingerprintWebView) {
            lc_inject_user_script_into_config(configuration);
        }
        SEL dsSel = NSSelectorFromString(@"websiteDataStore");
        if ([configuration respondsToSelector:dsSel]) {
            id ds = ((id (*)(id, SEL))objc_msgSend)(configuration, dsSel);
            lc_apply_proxy_to_datastore(ds);
        }
        SEL appNameSel = NSSelectorFromString(@"applicationNameForUserAgent");
        if ([configuration respondsToSelector:appNameSel]) {
            id s = ((id (*)(id, SEL))objc_msgSend)(configuration, appNameSel);
            if ([s isKindOfClass:NSString.class] && [(NSString *)s length] > 0) {
                appNameSuffix = (NSString *)s;
            }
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
                NSString *targetUA = cfg.effectiveUserAgent;
                if (appNameSuffix.length > 0 && ![targetUA containsString:appNameSuffix]) {
                    targetUA = [NSString stringWithFormat:@"%@ %@", targetUA, appNameSuffix];
                }
                ((void (*)(id, SEL, id))objc_msgSend)(webView, setUASel, targetUA);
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
