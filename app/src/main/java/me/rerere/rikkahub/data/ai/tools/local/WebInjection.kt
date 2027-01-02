package me.rerere.rikkahub.data.ai.tools.local

/**
 * 注入到后台托管 WebView 的脚本：
 * - hook fetch / XMLHttpRequest / sendBeacon，把请求与响应经 __rhBridge 回传给 Kotlin
 * - 暴露 __rhSnapshot / __rhAct 供 web_snapshot / web_act 调用（DOM 级，不靠坐标）
 */
internal object WebInjection {
    const val BRIDGE_NAME = "__rhBridge"

    /** 在页面加载开始时注入；重复注入幂等。 */
    val HOOK_JS: String = """
(function(){
  if (window.__rhHookInstalled__) return;
  window.__rhHookInstalled__ = true;
  var B = window.$BRIDGE_NAME;
  var cap = function(v){ try { if (v == null) return null; if (typeof v === 'string') return v.length > 65536 ? v.slice(0,65536) : v; return JSON.stringify(v).slice(0,65536); } catch(e){ return String(v).slice(0,4096); } };
  var emit = function(kind, method, url, headers, body, status, resp){
    try {
      if (!B || !B.record) return;
      B.record(JSON.stringify({kind:kind, method:String(method||'GET'), url:String(url||''),
        headers:cap(headers), body:cap(body), status:status, response:cap(resp), ts:Date.now()}));
    } catch(e){}
  };

  // ---- fetch ----
  try {
    var origFetch = window.fetch;
    if (typeof origFetch === 'function' && !origFetch.__rh) {
      window.fetch = function(input, init){
        var url = '', method = (init && init.method) || 'GET', headers = (init && init.headers) || null, body = (init && init.body);
        try {
          if (input && typeof input === 'object' && typeof input.url === 'string') {
            url = input.url; method = (init && init.method) || input.method || 'GET';
            headers = (init && init.headers) || input.headers;
          } else url = String(input);
        } catch(e){}
        try { emit('fetch', method, url, headers, body, null, null); } catch(e){}
        return origFetch.apply(this, arguments).then(function(res){
          try {
            var clone = res.clone();
            clone.text().then(function(t){ emit('fetch.response', method, url, headers, body, res.status, t); }).catch(function(){});
          } catch(e){}
          return res;
        });
      };
      window.fetch.__rh = true;
    }
  } catch(e){}

  // ---- XMLHttpRequest ----
  try {
    var xp = window.XMLHttpRequest && window.XMLHttpRequest.prototype;
    if (xp) {
      var metaKey = '__rhMeta';
      var oOpen = xp.open, oSend = xp.send, oSet = xp.setRequestHeader;
      if (oOpen && !oOpen.__rh) {
        xp.open = function(m, u){
          try { this[metaKey] = {method:m, url:String(u), headers:{}}; } catch(e){}
          return oOpen.apply(this, arguments);
        };
        xp.open.__rh = true;
      }
      if (oSet && !oSet.__rh) {
        xp.setRequestHeader = function(k, v){
          try { if (this[metaKey]) this[metaKey].headers[String(k)] = String(v); } catch(e){}
          return oSet.apply(this, arguments);
        };
        xp.setRequestHeader.__rh = true;
      }
      if (oSend && !oSend.__rh) {
        xp.send = function(body){
          var self = this;
          try { var mt = this[metaKey] || {method:'GET',url:'',headers:{}};
            emit('xhr', mt.method, mt.url, mt.headers, body, null, null);
            this.addEventListener('load', function(){
              try { emit('xhr.response', mt.method, mt.url, mt.headers, body, self.status, self.responseText); } catch(e){}
            });
          } catch(e){}
          return oSend.apply(this, arguments);
        };
        xp.send.__rh = true;
      }
    }
  } catch(e){}

  // ---- sendBeacon ----
  try {
    var ob = navigator.sendBeacon;
    if (typeof ob === 'function' && !ob.__rh) {
      navigator.sendBeacon = function(url, data){
        try { emit('beacon', 'POST', String(url), null, data, null, null); } catch(e){}
        return ob.apply(this, arguments);
      };
      navigator.sendBeacon.__rh = true;
    }
  } catch(e){}

  // ---- DOM 快照（DOM 级，带稳定 index，不是坐标）----
  window.__rhSnapshot = function(max){
    var lim = max || 80;
    var out = [];
    var sel = 'a,button,input,textarea,select,label,[role=button],[contenteditable=true],form';
    try {
      var nodes = document.querySelectorAll(sel);
      for (var i=0;i<nodes.length && out.length<lim;i++){
        var el = nodes[i], r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width:1,height:1};
        var tag = (el.tagName||'').toLowerCase();
        var typ = el.getAttribute ? (el.getAttribute('type')||'') : '';
        var txt = (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').trim().slice(0,120);
        var attrs = {};
        if (el.name) attrs.name = el.name;
        if (el.id) attrs.id = el.id;
        if (typ) attrs.type = typ;
        if (el.getAttribute && el.getAttribute('href')) attrs.href = el.getAttribute('href').slice(0,200);
        out.push({index:out.length, tag:tag, text:txt, attrs:attrs,
          visible: (r.width>0 && r.height>0) || tag==='input',
          checked: !!el.checked, disabled: !!el.disabled});
      }
    } catch(e){}
    return JSON.stringify({url:location.href, title:document.title,
      elements:out, storage:{localStorage:Object.keys(localStorage||{}).slice(0,40)}});
  };

  // ---- DOM 操作 ----
  window.__rhAct = function(action, opt){
    opt = opt || {};
    var nodes = [];
    try { nodes = Array.prototype.slice.call(document.querySelectorAll('a,button,input,textarea,select,label,[role=button],[contenteditable=true],form')); } catch(e){}
    function pick(){
      if (opt.selector) { try { var e = document.querySelector(opt.selector); if (e) return e; } catch(err){} }
      if (typeof opt.index === 'number' && nodes[opt.index]) return nodes[opt.index];
      return null;
    }
    try {
      if (action === 'navigate') { location.href = String(opt.url||''); return JSON.stringify({ok:true,navigate:opt.url}); }
      if (action === 'scroll') { window.scrollBy(0, opt.delta || 400); return JSON.stringify({ok:true,scroll:opt.delta||400}); }
      if (action === 'wait') return JSON.stringify({ok:true,url:location.href});
      var el = pick();
      if (!el) return JSON.stringify({ok:false,error:'element_not_found'});
      if (action === 'click') { el.click(); return JSON.stringify({ok:true,clicked:el.tagName}); }
      if (action === 'input') {
        var v = String(opt.text||'');
        if ('value' in el) { el.value = v; }
        else { el.textContent = v; }
        try { el.dispatchEvent(new Event('input',{bubbles:true})); el.dispatchEvent(new Event('change',{bubbles:true})); } catch(e){}
        return JSON.stringify({ok:true,value:v});
      }
      if (action === 'select') {
        var v2 = String(opt.value||'');
        try { el.value = v2; el.dispatchEvent(new Event('change',{bubbles:true})); } catch(e){}
        return JSON.stringify({ok:true,value:v2});
      }
      if (action === 'submit') {
        var f = el.tagName && el.tagName.toLowerCase()==='form' ? el : (el.closest ? el.closest('form') : null);
        if (f) { f.submit(); return JSON.stringify({ok:true,submit:true}); }
        el.click(); return JSON.stringify({ok:true,click:true});
      }
      return JSON.stringify({ok:false,error:'unsupported_action'});
    } catch(e){ return JSON.stringify({ok:false,error:String(e)}); }
  };
})();
""".trimIndent()
}
