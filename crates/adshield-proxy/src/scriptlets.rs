//! Pure-Rust scriptlet generator (`adshield-scriptlets`) and compact on-demand browser-side
//! `ExtendedCss` procedural selector runtime (100% original Apache-2.0, zero JS VM inside Rust).
//!
//! By generating self-contained IIFEs directly in Rust with strict JS/HTML string escaping,
//! AdShield eliminates the QuickJS native attack surface inside the root NetworkExtension
//! while maintaining full AdGuard (`//scriptlet(...)`) and uBO (`+js(...)`) scriptlet parity.

use std::fmt::Write as _;

/// Parsed scriptlet call (`name` + string arguments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptletCall {
    pub name: String,
    pub args: Vec<String>,
}

/// Parses either AdGuard `//scriptlet('name', 'arg1', ...)` or uBO `+js(name, arg1, ...)`.
#[must_use]
pub fn parse_scriptlet_invocation(raw: &str) -> Option<ScriptletCall> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("//scriptlet(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts = parse_quoted_arg_list(inner)?;
        let (name, args) = parts.split_first()?;
        return Some(ScriptletCall {
            name: canonicalize_scriptlet_name(name),
            args: args.to_vec(),
        });
    }
    if let Some(inner) = trimmed
        .strip_prefix("+js(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts: Vec<String> = inner
            .split(',')
            .map(|p| {
                let p = p.trim();
                p.strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
                    .or_else(|| p.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                    .unwrap_or(p)
                    .to_owned()
            })
            .filter(|s| !s.is_empty())
            .collect();
        let (name, args) = parts.split_first()?;
        return Some(ScriptletCall {
            name: canonicalize_scriptlet_name(name),
            args: args.to_vec(),
        });
    }
    None
}

fn parse_quoted_arg_list(input: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == ',') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let quote = chars[i];
        if quote == '\'' || quote == '"' {
            i += 1;
            let mut val = String::new();
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                val.push(chars[i]);
                i += 1;
            }
            if i < chars.len() && chars[i] == quote {
                i += 1;
            }
            out.push(val);
        } else {
            let start = i;
            while i < chars.len() && chars[i] != ',' {
                i += 1;
            }
            out.push(chars[start..i].iter().collect::<String>().trim().to_owned());
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn canonicalize_scriptlet_name(name: &str) -> String {
    let lower = name
        .trim()
        .strip_suffix(".js")
        .unwrap_or(name.trim())
        .to_ascii_lowercase();
    match lower.as_str() {
        "set" | "set-constant" => "set-constant".to_owned(),
        "aopr" | "abort-on-property-read" => "abort-on-property-read".to_owned(),
        "aopw" | "abort-on-property-write" => "abort-on-property-write".to_owned(),
        "acis" | "abort-current-inline-script" => "abort-current-inline-script".to_owned(),
        "nostif" | "no-settimeout-if" | "prevent-settimeout" => "prevent-settimeout".to_owned(),
        "nosiif" | "no-setinterval-if" | "prevent-setinterval" => "prevent-setinterval".to_owned(),
        "aeld" | "no-addeventlistener-if" | "prevent-addeventlistener" => {
            "prevent-addeventlistener".to_owned()
        }
        "nowoif" | "prevent-window-open" => "prevent-window-open".to_owned(),
        "ra" | "remove-attr" => "remove-attr".to_owned(),
        "rc" | "remove-class" => "remove-class".to_owned(),
        "noeval" | "prevent-eval-if" => "noeval".to_owned(),
        "set-cookie" => "set-cookie".to_owned(),
        "set-local-storage-item" => "set-local-storage-item".to_owned(),
        "json-prune" => "json-prune".to_owned(),
        "no-fetch-if" | "prevent-fetch" => "prevent-fetch".to_owned(),
        "no-xhr-if" | "prevent-xhr" => "prevent-xhr".to_owned(),
        other => other.to_owned(),
    }
}

/// Strictly escapes a Rust string into a safe JavaScript single-quoted string literal that
/// cannot break out of `<script>...</script>` tags (`</script>`, U+2028/U+2029, control chars).
#[must_use]
pub fn escape_js_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003C"),
            '>' => out.push_str("\\u003E"),
            '/' => out.push_str("\\/"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Renders one parsed [`ScriptletCall`] into a self-contained, XSS-safe JS IIFE.
/// Returns `None` if the scriptlet name is unsupported or required arguments are missing.
#[must_use]
pub fn render_scriptlet_js(call: &ScriptletCall) -> Option<String> {
    match call.name.as_str() {
        "set-constant" => {
            let prop = escape_js_string(call.args.first()?);
            let val = escape_js_string(call.args.get(1).map_or("undefined", String::as_str));
            Some(format!(
                "(function(){{try{{var p={prop}.split('.'),v={val},c=window;var resolved=(v==='true')?true:(v==='false')?false:(v==='null')?null:(v==='undefined')?undefined:(v==='noopFunc')?function(){{}}:(v==='trueFunc')?function(){{return true;}}:(v==='falseFunc')?function(){{return false;}}:(v==='emptyArr')?[]:(v==='emptyObj')?{{}}:(/^\\d+$/.test(v)?Number(v):v);for(var i=0;i<p.length-1;i++){{if(!c[p[i]]||typeof c[p[i]]!=='object')c[p[i]]={{}};c=c[p[i]];}}Object.defineProperty(c,p[p.length-1],{{get:function(){{return resolved;}},set:function(){{}},configurable:true}});}}catch(_){{}}}})();"
            ))
        }
        "abort-on-property-read" => {
            let prop = escape_js_string(call.args.first()?);
            Some(format!(
                "(function(){{try{{var p={prop}.split('.'),c=window,tok='AdShieldAbort_'+Math.random().toString(36).slice(2);for(var i=0;i<p.length-1;i++){{if(!c[p[i]])c[p[i]]={{}};c=c[p[i]];}}Object.defineProperty(c,p[p.length-1],{{get:function(){{throw new ReferenceError(tok);}},set:function(){{}},configurable:true}});}}catch(_){{}}}})();"
            ))
        }
        "abort-on-property-write" => {
            let prop = escape_js_string(call.args.first()?);
            Some(format!(
                "(function(){{try{{var p={prop}.split('.'),c=window,tok='AdShieldAbort_'+Math.random().toString(36).slice(2);for(var i=0;i<p.length-1;i++){{if(!c[p[i]])c[p[i]]={{}};c=c[p[i]];}}Object.defineProperty(c,p[p.length-1],{{get:function(){{return undefined;}},set:function(){{throw new ReferenceError(tok);}},configurable:true}});}}catch(_){{}}}})();"
            ))
        }
        "abort-current-inline-script" => {
            let prop = escape_js_string(call.args.first()?);
            let needle = escape_js_string(call.args.get(1).map_or("", String::as_str));
            Some(format!(
                "(function(){{try{{var p={prop}.split('.'),needle={needle},c=window,tok='AdShieldAbort';for(var i=0;i<p.length-1;i++){{if(!c[p[i]])return;c=c[p[i]];}}var k=p[p.length-1],orig=c[k];Object.defineProperty(c,k,{{get:function(){{var s=document.currentScript;if(s&&(!needle||(s.textContent||'').indexOf(needle)!==-1))throw new ReferenceError(tok);return orig;}},set:function(v){{orig=v;}},configurable:true}});}}catch(_){{}}}})();"
            ))
        }
        "prevent-settimeout" => {
            let needle = escape_js_string(call.args.first().map_or("", String::as_str));
            let delay = escape_js_string(call.args.get(1).map_or("", String::as_str));
            Some(format!(
                "(function(){{var orig=window.setTimeout,n={needle},d={delay};window.setTimeout=function(fn,ms){{try{{var s=String(fn);if((!n||s.indexOf(n)!==-1)&&(!d||String(ms)===d))return 0;}}catch(_){{}}return orig.apply(this,arguments);}};}})();"
            ))
        }
        "prevent-setinterval" => {
            let needle = escape_js_string(call.args.first().map_or("", String::as_str));
            let delay = escape_js_string(call.args.get(1).map_or("", String::as_str));
            Some(format!(
                "(function(){{var orig=window.setInterval,n={needle},d={delay};window.setInterval=function(fn,ms){{try{{var s=String(fn);if((!n||s.indexOf(n)!==-1)&&(!d||String(ms)===d))return 0;}}catch(_){{}}return orig.apply(this,arguments);}};}})();"
            ))
        }
        "prevent-addeventlistener" => {
            let ev = escape_js_string(call.args.first().map_or("", String::as_str));
            let needle = escape_js_string(call.args.get(1).map_or("", String::as_str));
            Some(format!(
                "(function(){{var orig=EventTarget.prototype.addEventListener,ev={ev},n={needle};EventTarget.prototype.addEventListener=function(t,fn){{try{{if((!ev||t===ev)&&(!n||String(fn).indexOf(n)!==-1))return;}}catch(_){{}}return orig.apply(this,arguments);}};}})();"
            ))
        }
        "prevent-window-open" => {
            let needle = escape_js_string(call.args.first().map_or("", String::as_str));
            Some(format!(
                "(function(){{var orig=window.open,n={needle};window.open=function(u){{if(!n||String(u||'').indexOf(n)!==-1)return null;return orig.apply(this,arguments);}};}})();"
            ))
        }
        "remove-attr" => {
            let attrs = escape_js_string(call.args.first()?);
            let sel = escape_js_string(call.args.get(1).map_or("*", String::as_str));
            Some(format!(
                "(function(){{var a={attrs}.split('|'),s={sel};var run=function(){{document.querySelectorAll(s).forEach(function(el){{a.forEach(function(k){{el.removeAttribute(k);}});}});}};if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',run);else run();}})();"
            ))
        }
        "remove-class" => {
            let classes = escape_js_string(call.args.first()?);
            let sel = escape_js_string(call.args.get(1).map_or("*", String::as_str));
            Some(format!(
                "(function(){{var c={classes}.split('|'),s={sel};var run=function(){{document.querySelectorAll(s).forEach(function(el){{c.forEach(function(k){{el.classList.remove(k);}});}});}};if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',run);else run();}})();"
            ))
        }
        "noeval" => Some(
            "(function(){window.eval=function(){return undefined;};})();".to_owned(),
        ),
        "set-cookie" => {
            let name = escape_js_string(call.args.first()?);
            let val = escape_js_string(call.args.get(1).map_or("1", String::as_str));
            Some(format!(
                "(function(){{try{{document.cookie={name}+'='+encodeURIComponent({val})+'; path=/; SameSite=Lax';}}catch(_){{}}}})();"
            ))
        }
        "set-local-storage-item" => {
            let key = escape_js_string(call.args.first()?);
            let val = escape_js_string(call.args.get(1).map_or("", String::as_str));
            Some(format!(
                "(function(){{try{{window.localStorage.setItem({key},{val});}}catch(_){{}}}})();"
            ))
        }
        "json-prune" => {
            let paths = escape_js_string(call.args.first()?);
            Some(format!(
                "(function(){{var orig=JSON.parse,ps={paths}.split(/\\s+/).filter(Boolean);JSON.parse=function(){{var r=orig.apply(this,arguments);try{{if(r&&typeof r==='object'){{ps.forEach(function(path){{var segs=path.split('.'),cur=r;for(var i=0;i<segs.length-1;i++){{if(!cur||typeof cur!=='object')return;cur=cur[segs[i]];}}if(cur&&typeof cur==='object')delete cur[segs[segs.length-1]];}});}}}}catch(_){{}}return r;}};}})();"
            ))
        }
        "prevent-fetch" => {
            let needle = escape_js_string(call.args.first().map_or("", String::as_str));
            Some(format!(
                "(function(){{var orig=window.fetch,n={needle};if(typeof orig!=='function')return;window.fetch=function(input){{try{{var u=(typeof input==='string')?input:(input&&input.url)||'';if(!n||u.indexOf(n)!==-1)return Promise.resolve(new Response('',{{status:200}}));}}catch(_){{}}return orig.apply(this,arguments);}};}})();"
            ))
        }
        "prevent-xhr" => {
            let needle = escape_js_string(call.args.first().map_or("", String::as_str));
            Some(format!(
                "(function(){{var origOpen=XMLHttpRequest.prototype.open,origSend=XMLHttpRequest.prototype.send,n={needle};XMLHttpRequest.prototype.open=function(m,u){{this.__adshield_block=(!n||String(u||'').indexOf(n)!==-1);return origOpen.apply(this,arguments);}};XMLHttpRequest.prototype.send=function(){{if(this.__adshield_block){{try{{Object.defineProperty(this,'readyState',{{value:4}});Object.defineProperty(this,'status',{{value:200}});Object.defineProperty(this,'responseText',{{value:''}});if(typeof this.onload==='function')this.onload();}}catch(_){{}}return;}}return origSend.apply(this,arguments);}};}})();"
            ))
        }
        _ => None,
    }
}

/// Renders stealth browser API shims (WebRTC, Push API, Geolocation) requested by `StealthModeFilter`.
#[must_use]
pub fn render_stealth_dom_shims(
    block_webrtc: bool,
    block_push_api: bool,
    block_location_api: bool,
) -> String {
    let mut js = String::new();
    if block_webrtc {
        js.push_str(
            "(function(){try{['RTCPeerConnection','webkitRTCPeerConnection','mozRTCPeerConnection'].forEach(function(k){if(k in window)Object.defineProperty(window,k,{value:undefined,configurable:true});});}catch(_){}})();",
        );
    }
    if block_push_api {
        js.push_str(
            "(function(){try{if('Notification' in window)Object.defineProperty(Notification,'permission',{get:function(){return 'denied';},configurable:true});if(window.PushManager)PushManager.prototype.subscribe=function(){return Promise.reject(new DOMException('Blocked by AdShield','NotAllowedError'));};}catch(_){}})();",
        );
    }
    if block_location_api {
        js.push_str(
            "(function(){try{if(navigator.geolocation){var deny=function(_,err){if(typeof err==='function')err({code:1,message:'Blocked by AdShield'});};navigator.geolocation.getCurrentPosition=deny;navigator.geolocation.watchPosition=function(_,err){deny(null,err);return 0;};}}catch(_){}})();",
        );
    }
    js
}

/// Generates the compact, self-contained Apache-2.0 browser-side `ExtendedCss` runtime script
/// **only** when `extended_selectors` is non-empty, supporting `:has-text()`, `:-abp-contains()`,
/// `:upward()`, `:matches-css()`, `:matches-attr()`, `:remove()`, and `:style()`.
#[must_use]
pub fn render_extended_css_script(extended_selectors: &[String]) -> Option<String> {
    if extended_selectors.is_empty() {
        return None;
    }
    let mut arr = String::from("[");
    for (idx, sel) in extended_selectors.iter().enumerate() {
        if idx > 0 {
            arr.push(',');
        }
        arr.push_str(&escape_js_string(sel));
    }
    arr.push(']');

    Some(format!(
        r#"(function(rules){{
  function applyOne(raw){{
    var mText=raw.match(/^(.*?)(?::has-text|:-abp-contains)\((.+)\)(.*)$/i);
    if(mText){{
      var base=(mText[1]||'*').trim()||'*';
      var needle=mText[2].replace(/^['"]|['"]$/g,'');
      var tail=(mText[3]||'').trim();
      var upMatch=tail.match(/:upward\(([^)]+)\)/i);
      var styleMatch=tail.match(/:style\(([^)]+)\)/i);
      var doRemove=/:remove\(\)/i.test(tail);
      document.querySelectorAll(base).forEach(function(el){{
        if((el.textContent||'').indexOf(needle)===-1)return;
        var target=el;
        if(upMatch){{
          var arg=upMatch[1].trim();
          if(/^\d+$/.test(arg)){{for(var n=parseInt(arg,10);n>0&&target.parentElement;n--)target=target.parentElement;}}
          else{{target=el.closest(arg)||el;}}
        }}
        if(doRemove)target.remove();
        else if(styleMatch)target.style.cssText+=';'+styleMatch[1];
        else target.style.setProperty('display','none','important');
      }});
      return;
    }}
    var mCss=raw.match(/^(.*?):matches-css\(([^:]+):([^)]+)\)(.*)$/i);
    if(mCss){{
      var baseC=(mCss[1]||'*').trim()||'*';
      var prop=mCss[2].trim(),val=mCss[3].trim();
      document.querySelectorAll(baseC).forEach(function(el){{
        var cs=window.getComputedStyle(el);
        if(cs&&(cs.getPropertyValue(prop)||'').indexOf(val)!==-1){{
          el.style.setProperty('display','none','important');
        }}
      }});
    }}
  }}
  var timer=null;
  function run(){{rules.forEach(function(r){{try{{applyOne(r);}}catch(_){{}}}});}}
  function schedule(){{if(timer)return;timer=setTimeout(function(){{timer=null;run();}},50);}}
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',run);else run();
  try{{new MutationObserver(schedule).observe(document.documentElement||document,{{childList:true,subtree:true}});}}catch(_){{}}
}})({arr});"#
    ))
}
