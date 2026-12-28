(() => {
  "use strict";

  const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

  function hexVal(code) {
    if (code >= 48 && code <= 57) return code - 48;
    if (code >= 97 && code <= 102) return code - 87;
    if (code >= 65 && code <= 70) return code - 55;
    return -1;
  }

  function percentDecode(input) {
    const out = [];
    for (let i = 0; i < input.length; i++) {
      const ch = input.charCodeAt(i);
      if (ch === 37 && i + 2 < input.length) {
        const hi = hexVal(input.charCodeAt(i + 1));
        const lo = hexVal(input.charCodeAt(i + 2));
        if (hi >= 0 && lo >= 0) {
          out.push((hi << 4) | lo);
          i += 2;
          continue;
        }
      }
      if (ch < 128) {
        out.push(ch);
      } else {
        const encoded = new TextEncoder().encode(input[i]);
        for (let j = 0; j < encoded.length; j++) out.push(encoded[j]);
      }
    }
    return utf8Decoder.decode(new Uint8Array(out));
  }

  function parseRfc3986Query(query) {
    const params = Object.create(null);
    if (!query) return params;
    for (const pair of query.split("&")) {
      if (!pair) continue;
      const idx = pair.indexOf("=");
      const rawK = idx >= 0 ? pair.slice(0, idx) : pair;
      const rawV = idx >= 0 ? pair.slice(idx + 1) : "";
      const k = percentDecode(rawK);
      const v = percentDecode(rawV);
      if (!(k in params)) params[k] = v;
    }
    return params;
  }

  function isTruthy(s) {
    const v = String(s || "").toLowerCase();
    return v === "1" || v === "true" || v === "yes";
  }

  function isPlainObject(v) {
    return v !== null && typeof v === "object" && !Array.isArray(v);
  }

  function cloneDeep(v) {
    return JSON.parse(JSON.stringify(v));
  }

  function nonEmptyStr(v) {
    return typeof v === "string" && v.length > 0 ? v : null;
  }

  function findOutboundByProtocol(arr, proto) {
    return arr.find((o) => isPlainObject(o) && o.protocol === proto) || null;
  }

  function parseXrayMasqueOutbound(obj) {
    const settings = isPlainObject(obj.settings) ? obj.settings : null;
    const stream = isPlainObject(obj.streamSettings) ? obj.streamSettings : null;
    const tls = stream && isPlainObject(stream.tlsSettings) ? stream.tlsSettings : null;
    const masque = stream && isPlainObject(stream.masqueSettings) ? stream.masqueSettings : null;
    const warp = masque && isPlainObject(masque.warp) ? masque.warp : null;
    if (!warp) throw new Error("В конфиге MASQUE отсутствует masqueSettings.warp");

    const privateKey = nonEmptyStr(warp.privateKey);
    if (!privateKey) throw new Error("В конфиге MASQUE отсутствует masqueSettings.warp.privateKey");

    const publicKey = nonEmptyStr(warp.publicKey);
    if (!publicKey) throw new Error("В конфиге MASQUE отсутствует masqueSettings.warp.publicKey");

    const addrs = Array.isArray(warp.address) ? warp.address.filter((a) => typeof a === "string") : [];
    const tunnelIpv4 = addrs.find((a) => !a.includes(":"));
    if (!tunnelIpv4) throw new Error("В конфиге MASQUE отсутствует IPv4 в masqueSettings.warp.address");
    const tunnelIpv6 = addrs.find((a) => a.includes(":")) || null;

    const alpnList = tls && Array.isArray(tls.alpn) ? tls.alpn.filter((a) => typeof a === "string") : [];
    let alpn = "h2";
    if (alpnList.includes("h3")) alpn = "h3";
    else if (alpnList.includes("h2")) alpn = "h2";

    const address =
      (settings && nonEmptyStr(settings.address)) ||
      (alpn === "h3" ? "162.159.198.1" : "162.159.198.2");

    const rawPort = settings && Number.isInteger(settings.port) && settings.port >= 1 && settings.port <= 65535
      ? settings.port
      : null;
    const port = rawPort ?? (alpn === "h3" ? 443 : 4443);

    const serverName = (tls && nonEmptyStr(tls.serverName)) || "consumer-masque.cloudflareclient.com";
    const host = (masque && nonEmptyStr(masque.host)) || null;
    const remoteDns =
      settings && Array.isArray(settings.remoteDNS) && settings.remoteDNS.length
        ? settings.remoteDNS.filter((x) => typeof x === "string")
        : ["1.1.1.1", "1.0.0.1"];

    return {
      address,
      port,
      server_name: serverName,
      alpn,
      host,
      private_key: privateKey,
      public_key: publicKey,
      tunnel_ipv4: tunnelIpv4,
      tunnel_ipv6: tunnelIpv6,
      remote_dns: remoteDns.length ? remoteDns : ["1.1.1.1", "1.0.0.1"],
    };
  }

  function parseUsqueConfig(obj) {
    const privateKey = nonEmptyStr(obj.private_key);
    if (!privateKey) throw new Error("В конфиге usque отсутствует private_key");
    const publicKey = nonEmptyStr(obj.endpoint_pub_key);
    if (!publicKey) throw new Error("В конфиге usque отсутствует endpoint_pub_key");
    const ipv4 = nonEmptyStr(obj.ipv4);
    if (!ipv4) throw new Error("В конфиге usque отсутствует ipv4");
    const ipv6 = nonEmptyStr(obj.ipv6);
    const epH2 = nonEmptyStr(obj.endpoint_h2_v4);
    const epH3 = nonEmptyStr(obj.endpoint_v4);

    return {
      address: epH2 || epH3 || "162.159.198.2",
      port: 4443,
      server_name: "consumer-masque.cloudflareclient.com",
      alpn: "h2",
      host: null,
      private_key: privateKey,
      public_key: publicKey,
      tunnel_ipv4: ipv4,
      tunnel_ipv6: ipv6,
      remote_dns: ["1.1.1.1", "1.0.0.1"],
    };
  }

  function parseWarpInput(input) {
    let val;
    try {
      val = JSON.parse(String(input || "").trim());
    } catch (e) {
      throw new Error(`Невалидный WARP JSON: ${e.message}`);
    }

    if (Array.isArray(val)) {
      const m = findOutboundByProtocol(val, "masque");
      if (m) return parseXrayMasqueOutbound(m);
      if (findOutboundByProtocol(val, "wireguard")) {
        throw new Error("Обнаружен WireGuard вместо MASQUE. Используйте JSON от warpscout или usque.");
      }
      throw new Error("Не удалось найти MASQUE WARP outbound во входном JSON");
    }

    if (!isPlainObject(val)) throw new Error("Не удалось найти MASQUE WARP outbound во входном JSON");

    if (Array.isArray(val.outbounds)) {
      const m = findOutboundByProtocol(val.outbounds, "masque");
      if (m) return parseXrayMasqueOutbound(m);
      if (findOutboundByProtocol(val.outbounds, "wireguard")) {
        throw new Error("Обнаружен WireGuard вместо MASQUE. Используйте JSON от warpscout или usque.");
      }
      throw new Error("Не удалось найти MASQUE WARP outbound в outbounds");
    }

    if (val.protocol === "masque") return parseXrayMasqueOutbound(val);
    if (val.protocol === "wireguard") {
      throw new Error("Обнаружен WireGuard вместо MASQUE. Используйте JSON от warpscout или usque.");
    }

    if ("private_key" in val && "endpoint_pub_key" in val) {
      return parseUsqueConfig(val);
    }

    throw new Error("Не удалось найти MASQUE WARP outbound или конфиг usque");
  }

  function stripAllowInsecure(tls, label, warnings) {
    let removed = false;
    for (const key of ["allowInsecure", "insecure"]) {
      if (key in tls) {
        const v = tls[key];
        delete tls[key];
        if (v === true || (typeof v === "string" && isTruthy(v))) {
          removed = true;
        }
      }
    }
    if (removed) {
      warnings.push(`${label}.allowInsecure удалён: Xray-core v26.x требует строгую проверку TLS или pcs/vcn`);
    }
  }

  function checkFlowWarning(flow, network, security, encryption, warnings) {
    if (!flow) return;
    const isRaw = network === "tcp" || network === "raw";
    if (
      flow.startsWith("xtls-rprx-vision") &&
      encryption === "none" &&
      (!isRaw || (security !== "tls" && security !== "reality"))
    ) {
      warnings.push(
        `flow \`${flow}\` без VLESS Encryption работает только с tcp/raw + tls/reality (сейчас ${network}+${security})`
      );
    }
  }

  function normalizeXhttpExtra(extra, outerHostRef, warnings) {
    if (isPlainObject(extra.headers)) {
      const hostKey = Object.keys(extra.headers).find((k) => k.toLowerCase() === "host");
      if (hostKey !== undefined) {
        const val = extra.headers[hostKey];
        delete extra.headers[hostKey];
        if (!outerHostRef.value && typeof val === "string" && val.length > 0) {
          outerHostRef.value = val;
        }
      }
      if (Object.keys(extra.headers).length === 0) {
        delete extra.headers;
      }
    }

    if (isPlainObject(extra.downloadSettings)) {
      const dl = extra.downloadSettings;
      if (isPlainObject(dl.tlsSettings)) {
        stripAllowInsecure(dl.tlsSettings, "downloadSettings.tlsSettings", warnings);
        if (
          typeof dl.tlsSettings.fingerprint === "string" &&
          (!dl.tlsSettings.fingerprint || dl.tlsSettings.fingerprint.toLowerCase() === "none")
        ) {
          delete dl.tlsSettings.fingerprint;
        }
      }
      if (isPlainObject(dl.grpcSettings) && dl.grpcSettings.mode === "gun") {
        delete dl.grpcSettings.mode;
      }
    }
  }

  function parseXrayVlessOutbound(obj) {
    const settings = isPlainObject(obj.settings) ? obj.settings : null;
    if (!settings) throw new Error("В выходном VLESS отсутствует settings");

    let address, port, id, encryption, flow;
    const vnext = Array.isArray(settings.vnext) && isPlainObject(settings.vnext[0]) ? settings.vnext[0] : null;
    if (vnext) {
      const client = Array.isArray(vnext.users) && isPlainObject(vnext.users[0]) ? vnext.users[0] : null;
      if (!client) throw new Error("В выходном VLESS отсутствует proxy.auth");
      address = vnext.address;
      port = vnext.port;
      id = client.id;
      encryption = client.encryption;
      flow = client.flow;
    } else {
      address = settings.address;
      port = settings.port;
      id = settings.id;
      encryption = settings.encryption;
      flow = settings.flow;
    }

    address = nonEmptyStr(address);
    if (!address) throw new Error("В выходном VLESS отсутствует address");
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Некорректный порт: ${port}`);
    }
    id = nonEmptyStr(id);
    if (!id) throw new Error("В выходном VLESS отсутствует id");
    encryption = nonEmptyStr(encryption) || "none";
    flow = nonEmptyStr(flow);

    const warnings = [];
    const streamSettings = isPlainObject(obj.streamSettings)
      ? cloneDeep(obj.streamSettings)
      : { network: "tcp", security: "none" };

    if (isPlainObject(streamSettings.tlsSettings)) {
      stripAllowInsecure(streamSettings.tlsSettings, "tlsSettings", warnings);
    }
    for (const key of ["xhttpSettings", "splithttpSettings"]) {
      if (isPlainObject(streamSettings[key]) && isPlainObject(streamSettings[key].extra)) {
        const ref = { value: nonEmptyStr(streamSettings[key].host) };
        normalizeXhttpExtra(streamSettings[key].extra, ref, warnings);
        if (!streamSettings[key].host && ref.value) {
          streamSettings[key].host = ref.value;
        }
      }
    }

    const net = streamSettings.method || streamSettings.network || "tcp";
    const sec = streamSettings.security || "none";
    checkFlowWarning(flow, net, sec, encryption, warnings);

    return {
      remarks: null,
      address,
      port,
      id,
      encryption,
      flow,
      stream_settings: streamSettings,
      warnings,
    };
  }

  function parseVlessUri(raw) {
    let url;
    try {
      url = new URL(raw);
    } catch (e) {
      throw new Error(`Невалидный URL: ${e.message}`);
    }

    const id = percentDecode(url.username || "");
    if (!id) throw new Error("В ссылке VLESS отсутствует UUID");

    const address = (url.hostname || "").replace(/^\[|\]$/g, "");
    if (!address) throw new Error("В ссылке VLESS отсутствует host");

    const portNum = url.port ? Number(url.port) : NaN;
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error("В ссылке VLESS отсутствует или некорректен порт");
    }

    const rawHash = url.hash.startsWith("#") ? url.hash.slice(1) : url.hash;
    const remarks = rawHash ? percentDecode(rawHash) : null;

    const rawQuery = url.search.startsWith("?") ? url.search.slice(1) : url.search;
    const params = parseRfc3986Query(rawQuery);
    const get = (k) => (k in params && params[k].length > 0 ? params[k] : null);

    const warnings = [];
    const encryption = get("encryption") || "none";
    const flow = get("flow");

    const rawType = (get("type") || "tcp").toLowerCase();
    let network;
    if (rawType === "tcp" || rawType === "raw") network = "tcp";
    else if (rawType === "xhttp" || rawType === "splithttp") network = "xhttp";
    else if (rawType === "ws" || rawType === "websocket") network = "ws";
    else if (rawType === "httpupgrade") network = "httpupgrade";
    else if (rawType === "grpc") network = "grpc";
    else if (rawType === "kcp" || rawType === "mkcp") network = "kcp";
    else if (rawType === "http" || rawType === "h2" || rawType === "h3") {
      throw new Error(`Неподдерживаемый транспорт ${rawType} (удалён в Xray-core v26, используйте xhttp)`);
    } else if (rawType === "quic") {
      throw new Error("Неподдерживаемый транспорт quic (удалён в Xray-core v26)");
    } else if (rawType === "masque" || rawType === "hysteria" || rawType === "xdrive") {
      throw new Error(`Транспорт ${rawType} требует JSON-конфига`);
    } else {
      throw new Error(`Неподдерживаемый транспорт: ${rawType}`);
    }

    const security = (get("security") || "none").toLowerCase();
    const stream = { network, security };

    let hasFm = false;
    const fmStr = get("fm");
    if (fmStr) {
      let fmVal;
      try {
        fmVal = JSON.parse(fmStr);
      } catch (e) {
        throw new Error(`Некорректный параметр fm: ${e.message}`);
      }
      if (!isPlainObject(fmVal)) throw new Error("Параметр fm должен быть JSON-объектом");
      stream.finalmask = fmVal;
      hasFm = true;
    }

    if ((get("allowInsecure") && isTruthy(get("allowInsecure"))) || (get("insecure") && isTruthy(get("insecure")))) {
      warnings.push("allowInsecure/insecure проигнорирован: в Xray-core v26.x используйте pcs/vcn");
    }

    if (security === "none") {
      // no security block
    } else if (security === "tls") {
      const tls = { serverName: get("sni") || address };
      const fp = get("fp");
      if (fp && fp.toLowerCase() !== "none") tls.fingerprint = fp;
      const alpnRaw = get("alpn");
      if (alpnRaw) {
        const list = alpnRaw.split(",").map((s) => s.trim()).filter(Boolean);
        if (list.length) tls.alpn = list;
      }
      if (get("ech")) tls.echConfigList = get("ech");
      if (get("pcs")) tls.pinnedPeerCertSha256 = get("pcs");
      if (get("vcn")) tls.verifyPeerCertByName = get("vcn");
      stream.tlsSettings = tls;
    } else if (security === "reality") {
      const reality = { serverName: get("sni") || address };
      const fp = get("fp");
      reality.fingerprint = fp && fp.toLowerCase() !== "none" ? fp : "chrome";
      const pbk = get("pbk") || get("password");
      if (pbk) reality.publicKey = pbk;
      if (get("sid")) reality.shortId = get("sid");
      if (get("spx")) reality.spiderX = get("spx");
      if (get("pqv")) reality.mldsa65Verify = get("pqv");
      stream.realitySettings = reality;
    } else {
      throw new Error(`Неподдерживаемый security: ${security}`);
    }

    if (network === "tcp") {
      const headerType = get("headerType") || "none";
      if (headerType.toLowerCase() === "http") {
        const pathRaw = get("path");
        const paths = pathRaw
          ? pathRaw.split(",").map((s) => s.trim()).filter(Boolean)
          : ["/"];
        const req = { path: paths.length ? paths : ["/"] };
        const hostRaw = get("host");
        if (hostRaw) {
          const hosts = hostRaw.split(",").map((s) => s.trim()).filter(Boolean);
          if (hosts.length) req.headers = { Host: hosts };
        }
        stream.tcpSettings = { header: { type: "http", request: req } };
      } else if (headerType.toLowerCase() !== "none") {
        throw new Error(`Неизвестный headerType для TCP: ${headerType}`);
      }
    } else if (network === "xhttp") {
      const outerHostRef = { value: get("host") };
      let pathVal = get("path");
      let modeVal = get("mode");
      let xpadding;
      let extraClean = null;

      const extraStr = get("extra");
      if (extraStr) {
        let extraObj;
        try {
          extraObj = JSON.parse(extraStr);
        } catch (e) {
          throw new Error(`Некорректный параметр extra: ${e.message}`);
        }
        if (!isPlainObject(extraObj)) throw new Error("Параметр extra должен быть JSON-объектом");

        if (!outerHostRef.value && nonEmptyStr(extraObj.host)) outerHostRef.value = extraObj.host;
        if (!pathVal && nonEmptyStr(extraObj.path)) pathVal = extraObj.path;
        if (!modeVal && nonEmptyStr(extraObj.mode)) modeVal = extraObj.mode;
        delete extraObj.host;
        delete extraObj.path;
        delete extraObj.mode;

        if ("xPaddingBytes" in extraObj) {
          xpadding = extraObj.xPaddingBytes;
          delete extraObj.xPaddingBytes;
        }
        normalizeXhttpExtra(extraObj, outerHostRef, warnings);
        if (Object.keys(extraObj).length > 0) {
          extraClean = extraObj;
        }
      }

      if (xpadding === undefined && get("xPaddingBytes")) {
        xpadding = get("xPaddingBytes");
      }

      const xhttp = {};
      if (outerHostRef.value) xhttp.host = outerHostRef.value;
      xhttp.path = pathVal || "/";
      xhttp.mode = modeVal || "auto";
      if (xpadding !== undefined) xhttp.xPaddingBytes = xpadding;
      if (extraClean) xhttp.extra = extraClean;
      stream.xhttpSettings = xhttp;
    } else if (network === "ws") {
      const ws = { path: get("path") || "/" };
      if (get("host")) ws.host = get("host");
      const hbRaw = get("heartbeatPeriod");
      if (hbRaw) {
        const hb = Number(hbRaw);
        if (!Number.isInteger(hb) || hb < 0) {
          throw new Error(`Некорректный heartbeatPeriod: ${hbRaw}`);
        }
        if (hb > 0) ws.heartbeatPeriod = hb;
      }
      stream.wsSettings = ws;
    } else if (network === "httpupgrade") {
      const hu = { path: get("path") || "/" };
      if (get("host")) hu.host = get("host");
      stream.httpupgradeSettings = hu;
    } else if (network === "grpc") {
      const grpc = {};
      if (get("serviceName")) grpc.serviceName = get("serviceName");
      if (get("authority")) grpc.authority = get("authority");
      const mode = get("mode");
      if (mode) {
        if (mode === "multi") grpc.multiMode = true;
        else if (mode === "gun") {
          // default
        } else if (mode === "guna") {
          throw new Error("Неподдерживаемый режим gRPC: guna");
        } else {
          throw new Error(`Неизвестный режим gRPC: ${mode}`);
        }
      }
      stream.grpcSettings = grpc;
    } else if (network === "kcp") {
      const legacyHeader = get("headerType") && get("headerType").toLowerCase() !== "none";
      const legacySeed = Boolean(get("seed"));
      if ((legacyHeader || legacySeed) && !hasFm) {
        throw new Error("Устаревшие mKCP seed/headerType удалены в Xray-core v26.x: используйте fm (finalmask)");
      }
      if (legacyHeader || legacySeed) {
        warnings.push("Устаревшие mKCP seed/headerType пропущены, так как задан fm");
      }
      const kcp = {};
      for (const key of ["mtu", "tti", "uplinkCapacity", "downlinkCapacity", "readBufferSize", "writeBufferSize"]) {
        const rawNum = get(key);
        if (rawNum) {
          const n = Number(rawNum);
          if (!Number.isInteger(n) || n < 0) throw new Error(`Некорректный ${key}: ${rawNum}`);
          kcp[key] = n;
        }
      }
      if (get("congestion")) kcp.congestion = isTruthy(get("congestion"));
      if (Object.keys(kcp).length) stream.kcpSettings = kcp;
    }

    checkFlowWarning(flow, network, security, encryption, warnings);

    return {
      remarks,
      address,
      port: portNum,
      id,
      encryption,
      flow,
      stream_settings: stream,
      warnings,
    };
  }

  function parseProxyInput(input) {
    const trimmed = String(input || "").trim();
    if (!trimmed) throw new Error("Пустой ввод прокси");
    if (trimmed.slice(0, 8).toLowerCase() === "vless://") {
      return parseVlessUri(trimmed);
    }

    let val;
    try {
      val = JSON.parse(trimmed);
    } catch (e) {
      throw new Error(`Невалидный JSON прокси: ${e.message}`);
    }

    if (Array.isArray(val)) {
      const vless = findOutboundByProtocol(val, "vless");
      if (!vless) throw new Error("В JSON-массиве не найден VLESS outbound");
      return parseXrayVlessOutbound(vless);
    }

    if (!isPlainObject(val)) throw new Error("Ожидается vless://... или Xray VLESS JSON");

    if (Array.isArray(val.outbounds)) {
      const vless = findOutboundByProtocol(val.outbounds, "vless");
      if (!vless) throw new Error("В outbounds не найден VLESS outbound");
      return parseXrayVlessOutbound(vless);
    }

    if (typeof val.protocol === "string") {
      if (val.protocol !== "vless") {
        throw new Error(`Неподдерживаемый протокол прокси: ${val.protocol} (поддерживается vless)`);
      }
      return parseXrayVlessOutbound(val);
    }

    throw new Error("Не удалось распознать VLESS прокси");
  }

  function buildInbounds(opts) {
    if (opts.target === "windows-tun") {
      return [
        {
          tag: "tun-in",
          protocol: "tun",
          settings: {
            name: "xray_tun",
            mtu: opts.mtu,
            gateway: ["172.30.255.1/30"],
            dns: opts.tun_dns,
            autoSystemRoutingTable: ["0.0.0.0/0"],
            autoOutboundsInterface: opts.interface,
            autoSystemWfpBlockLeak: ["dns", "misconfigtun"],
          },
          sniffing: { enabled: false },
        },
      ];
    }

    return [
      {
        tag: "socks",
        listen: "127.0.0.1",
        port: 10808,
        protocol: "socks",
        settings: { auth: "noauth", udp: true },
        sniffing: { enabled: false },
      },
      {
        tag: "http",
        listen: "127.0.0.1",
        port: 10809,
        protocol: "http",
        settings: {},
        sniffing: { enabled: false },
      },
    ];
  }

  function buildProxyOutbound(proxy, opts) {
    const mobile = opts.target === "ios";
    const settings = {
      address: proxy.address,
      port: proxy.port,
      id: proxy.id,
      encryption: proxy.encryption,
    };
    if (proxy.flow) settings.flow = proxy.flow;

    const stream = isPlainObject(proxy.stream_settings) ? cloneDeep(proxy.stream_settings) : {};
    const net = stream.method || stream.network || "tcp";

    if (net === "xhttp" || net === "splithttp") {
      const key = "xhttpSettings" in stream || !("splithttpSettings" in stream)
        ? "xhttpSettings"
        : "splithttpSettings";
      if (!isPlainObject(stream[key])) stream[key] = {};
      const xhttpObj = stream[key];

      if (opts.xpadding_override && opts.xpadding_override.trim()) {
        xhttpObj.xPaddingBytes = opts.xpadding_override.trim();
      }

      const hasExistingXmux =
        "xmux" in xhttpObj ||
        (isPlainObject(xhttpObj.extra) && "xmux" in xhttpObj.extra);

      const forceXmux =
        !opts.preserve_xhttp_xmux ||
        Boolean(opts.max_connections && opts.max_connections.trim());

      let extraObj = null;
      if (isPlainObject(xhttpObj.extra)) {
        extraObj = xhttpObj.extra;
        delete extraObj.host;
        delete extraObj.path;
        delete extraObj.mode;
        if (forceXmux) delete extraObj.xmux;
        if (Object.keys(extraObj).length === 0) extraObj = null;
      }
      delete xhttpObj.extra;

      let computedXmux = null;
      if (forceXmux || !hasExistingXmux) {
        const maxConn = (opts.max_connections && opts.max_connections.trim()) || (mobile ? "2-4" : "6-8");
        computedXmux = {
          maxConnections: maxConn,
          cMaxReuseTimes: 0,
          hMaxRequestTimes: mobile ? "300-600" : "600-900",
          hMaxReusableSecs: mobile ? "600-1200" : "1800-3000",
        };
      }

      if (extraObj) {
        if ("xPaddingBytes" in xhttpObj) {
          extraObj.xPaddingBytes = xhttpObj.xPaddingBytes;
        }
        if (computedXmux) {
          extraObj.xmux = computedXmux;
          delete xhttpObj.xmux;
        } else if ("xmux" in xhttpObj) {
          if (!("xmux" in extraObj)) extraObj.xmux = xhttpObj.xmux;
          delete xhttpObj.xmux;
        }
        xhttpObj.extra = extraObj;
      } else if (computedXmux) {
        xhttpObj.xmux = computedXmux;
      }
    }

    const sockopt = isPlainObject(stream.sockopt) ? stream.sockopt : {};
    delete stream.sockopt;
    sockopt.dialerProxy = "warp";
    stream.sockopt = sockopt;

    return {
      tag: "proxy",
      protocol: "vless",
      settings,
      streamSettings: stream,
    };
  }

  function buildWarpOutbound(warp, opts) {
    const alpn = opts.alpn_override || warp.alpn;
    const address = (opts.endpoint_override && opts.endpoint_override.trim()) || warp.address;
    const port = opts.port_override || warp.port;
    const sni = (opts.sni_override && opts.sni_override.trim()) || warp.server_name;
    const host = (opts.host_override && opts.host_override.trim()) || warp.host;

    const tunnelAddrs = [warp.tunnel_ipv4];
    if (opts.include_ipv6 && warp.tunnel_ipv6) tunnelAddrs.push(warp.tunnel_ipv6);

    const masqueSettings = {};
    if (host) masqueSettings.host = host;
    masqueSettings.warp = {
      privateKey: warp.private_key,
      publicKey: warp.public_key,
      address: tunnelAddrs,
    };

    const transportKey = opts.target === "windows-tun" ? "method" : "network";
    const stream = {};
    stream[transportKey] = "masque";
    stream.security = "tls";
    stream.tlsSettings = {
      serverName: sni,
      alpn: [alpn],
    };
    stream.masqueSettings = masqueSettings;

    return {
      tag: "warp",
      protocol: "masque",
      settings: {
        address,
        port,
        remoteDNS: warp.remote_dns,
      },
      streamSettings: stream,
    };
  }

  function buildConfig(warpInputStr, proxyInputStr, opts) {
    const warp = parseWarpInput(warpInputStr);
    const proxy = parseProxyInput(proxyInputStr);
    const mobile = opts.target === "ios";

    const root = {};
    if (opts.target === "ios") root.remarks = opts.name;

    root.log = {
      access: "none",
      error: opts.log_level === "none" ? "none" : "",
      loglevel: opts.log_level,
      dnsLog: false,
    };

    const bufferSize = opts.buffer_size_kb !== null ? opts.buffer_size_kb : mobile ? 64 : 2048;
    root.policy = {
      levels: {
        "0": {
          handshake: mobile ? 8 : 10,
          connIdle: mobile ? 120 : 300,
          uplinkOnly: 1,
          downlinkOnly: 1,
          statsUserUplink: false,
          statsUserDownlink: false,
          statsUserOnline: false,
          bufferSize,
        },
      },
      system: {
        statsInboundUplink: false,
        statsInboundDownlink: false,
        statsOutboundUplink: false,
        statsOutboundDownlink: false,
      },
    };

    root.inbounds = buildInbounds(opts);
    root.outbounds = [buildProxyOutbound(proxy, opts), buildWarpOutbound(warp, opts)];
    root.routing =
      opts.target === "windows-tun"
        ? {
            domainStrategy: "AsIs",
            rules: [{ type: "field", inboundTag: ["tun-in"], outboundTag: "proxy" }],
          }
        : {
            domainStrategy: "AsIs",
            rules: [{ type: "field", network: "tcp,udp", outboundTag: "proxy" }],
          };

    return {
      config: opts.pretty ? JSON.stringify(root, null, 2) : JSON.stringify(root),
      filename: opts.target === "windows-tun" ? "windows-tun.json" : "ios.json",
      warnings: proxy.warnings,
    };
  }

  function formatWarpBadge(warpInputStr) {
    const w = parseWarpInput(warpInputStr);
    return `MASQUE ${w.alpn.toUpperCase()} · ${w.address}:${w.port} · SNI: ${w.server_name}`;
  }

  function formatProxyBadge(proxyInputStr) {
    const p = parseProxyInput(proxyInputStr);
    const ss = isPlainObject(p.stream_settings) ? p.stream_settings : {};
    const net = ss.method || ss.network || "tcp";
    const sec = ss.security || "none";
    const tags = [];
    if (isPlainObject(ss.finalmask)) tags.push("FM");
    if (isPlainObject(ss.tlsSettings) && "echConfigList" in ss.tlsSettings) tags.push("ECH");
    if (isPlainObject(ss.tlsSettings) && "pinnedPeerCertSha256" in ss.tlsSettings) tags.push("PCS");
    if (isPlainObject(ss.realitySettings) && "mldsa65Verify" in ss.realitySettings) tags.push("PQV");
    const suffix = tags.length ? ` [${tags.join(",")}]` : "";
    return `VLESS ${String(net).toUpperCase()}+${String(sec).toUpperCase()}${suffix} · ${p.address}:${p.port}`;
  }

  // ===== UI wiring (design untouched) =====
  const el = (id) => document.getElementById(id);

  const engineStatus = el("wasm-status");
  const proxyInput = el("proxy-input");
  const warpInput = el("warp-input");
  const statusBar = el("status-bar");
  const proxyBadge = el("proxy-badge");
  const warpBadge = el("warp-badge");
  const outputWarn = el("output-warn");
  const outputError = el("output-error");
  const outputCode = el("output-code");
  const outputMeta = el("output-meta");
  const btnGenerate = el("btn-generate");
  const btnNewWarp = el("btn-new-warp");
  const btnClear = el("btn-clear");
  const btnCopy = el("btn-copy");
  const btnDownload = el("btn-download");
  const tunGroup = el("tun-group");
  const settingsDrawer = el("settings-drawer");
  const settingsToggle = el("settings-toggle");
  const snackbar = el("snackbar");

  let currentTarget = "windows-tun";
  let generatedWarpJson = "";
  let lastProxyRaw = "";
  let lastConfig = "";
  let lastFilename = "config.json";
  let busy = false;
  let snackTimer = null;

  function setSettingsOpen(open) {
    if (!settingsDrawer || !settingsToggle) return;
    settingsDrawer.classList.toggle("is-open", open);
    settingsToggle.setAttribute("aria-expanded", String(open));
  }

  function showSnack(msg) {
    if (!snackbar) return;
    snackbar.textContent = msg;
    snackbar.classList.add("is-visible");
    clearTimeout(snackTimer);
    snackTimer = setTimeout(() => snackbar.classList.remove("is-visible"), 2200);
  }

  function refreshStatusBarVisibility() {
    if (!statusBar) return;
    const hasAny =
      (proxyBadge?.textContent.trim().length || 0) > 0 ||
      (warpBadge?.textContent.trim().length || 0) > 0 ||
      !btnNewWarp?.hidden ||
      lastProxyRaw.length > 0 ||
      (proxyInput?.value.trim().length || 0) > 0;
    statusBar.hidden = !hasAny;
  }

  function setStatus(node, text, kind = "") {
    if (!node) return;
    node.textContent = text;
    node.className = kind ? `status-line ${kind}` : "status-line";
    refreshStatusBarVisibility();
  }

  function showWarn(warnings) {
    if (!outputWarn) return;
    if (!warnings || !warnings.length) {
      outputWarn.hidden = true;
      outputWarn.textContent = "";
      return;
    }
    outputWarn.hidden = false;
    outputWarn.textContent = warnings.map((w) => `⚠ ${w}`).join("\n");
  }

  function showError(msg) {
    if (!outputError) return;
    if (!msg) {
      outputError.hidden = true;
      outputError.textContent = "";
      return;
    }
    outputError.hidden = false;
    outputError.textContent = msg;
  }

  function updateTargetUI() {
    document.querySelectorAll("#target-tabs .tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.target === currentTarget);
    });
    if (tunGroup) {
      tunGroup.classList.toggle("hidden", currentTarget !== "windows-tun");
    }
  }

  function abToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function parseOptionalInt(value, min, max, label) {
    const s = value ? value.trim() : "";
    if (!s) return null;
    const n = Number(s);
    if (!Number.isInteger(n) || n < min || n > max) {
      throw new Error(`${label}: целое число от ${min} до ${max}`);
    }
    return n;
  }

  function collectOptions(hasCustomWarp) {
    const port = parseOptionalInt(el("opt-port")?.value || "", 1, 65535, "Порт WARP");
    const bufferSize = parseOptionalInt(el("opt-buffer")?.value || "", 0, 65536, "bufferSize");
    const mtu = parseOptionalInt(el("opt-mtu")?.value || "", 576, 9000, "TUN MTU") ?? 1500;
    const dns = (el("opt-dns")?.value || "").split(",").map((s) => s.trim()).filter(Boolean);

    const alpnVal = el("opt-alpn")?.value || null;
    const sniVal = el("opt-sni")?.value.trim() || null;

    return {
      target: currentTarget,
      name: el("opt-name")?.value.trim() || "WARP-Chain",
      log_level: el("opt-log")?.value || "error",
      include_ipv6: Boolean(el("opt-ipv6")?.checked),
      interface: el("opt-interface")?.value.trim() || "auto",
      mtu,
      tun_dns: dns.length ? dns : ["9.9.9.9", "149.112.112.112"],
      buffer_size_kb: bufferSize,
      max_connections: el("opt-maxconn")?.value.trim() || null,
      preserve_xhttp_xmux: !Boolean(el("opt-override-xmux")?.checked),
      xpadding_override: el("opt-xpadding")?.value.trim() || null,
      alpn_override: hasCustomWarp ? alpnVal : alpnVal || "h2",
      endpoint_override: el("opt-endpoint")?.value.trim() || null,
      port_override: port,
      sni_override: hasCustomWarp ? sniVal : sniVal || "cdn.jsdelivr.net",
      host_override: el("opt-host")?.value.trim() || null,
      pretty: !Boolean(el("opt-compact")?.checked),
    };
  }

  function getActiveWarpJson() {
    const custom = warpInput?.value.trim();
    if (custom) return { json: custom, isCustom: true };
    if (generatedWarpJson) return { json: generatedWarpJson, isCustom: false };
    return null;
  }

  function updateProxyValidation() {
    const raw = (lastProxyRaw || proxyInput?.value || "").trim();
    if (!raw) {
      setStatus(proxyBadge, "");
      return;
    }
    try {
      setStatus(proxyBadge, `Прокси · ${formatProxyBadge(raw)}`, "ok");
    } catch (e) {
      setStatus(proxyBadge, e.message || String(e), "err");
    }
  }

  function rebuildFromCache() {
    const proxyRaw = (lastProxyRaw || proxyInput?.value || "").trim();
    const activeWarp = getActiveWarpJson();

    if (activeWarp) {
      try {
        if (btnNewWarp) btnNewWarp.hidden = activeWarp.isCustom;
        setStatus(warpBadge, `WARP · ${formatWarpBadge(activeWarp.json)}`, "ok");
      } catch (e) {
        if (btnNewWarp) btnNewWarp.hidden = activeWarp.isCustom;
        setStatus(warpBadge, e.message || String(e), "err");
      }
    } else {
      if (btnNewWarp) btnNewWarp.hidden = true;
      setStatus(warpBadge, "");
    }

    if (!proxyRaw || !activeWarp) return;

    try {
      const opts = collectOptions(activeWarp.isCustom);
      if (!activeWarp.isCustom && !opts.port_override) {
        opts.port_override = opts.alpn_override === "h3" ? 443 : 4443;
      }
      const parsed = buildConfig(activeWarp.json, proxyRaw, opts);
      lastConfig = parsed.config;
      lastFilename = parsed.filename;
      if (outputCode) outputCode.textContent = lastConfig;
      const bytes = new Blob([lastConfig]).size;
      if (outputMeta) outputMeta.textContent = `${lastFilename} · ${(bytes / 1024).toFixed(2)} КБ`;
      if (btnCopy) btnCopy.disabled = false;
      if (btnDownload) btnDownload.disabled = false;
      showWarn(parsed.warnings);
      showError("");
    } catch (e) {
      lastConfig = "";
      if (btnCopy) btnCopy.disabled = true;
      if (btnDownload) btnDownload.disabled = true;
      showWarn([]);
      showError(e.message || String(e));
      if (outputMeta) outputMeta.textContent = "";
    }
  }

  async function generateNewWarpAccount() {
    const apiUrl = el("opt-api-url")?.value.trim() || "/api/register";
    if (!globalThis.crypto?.subtle) {
      throw new Error("Web Crypto API недоступен (нужен HTTPS или localhost).");
    }

    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const pubDer = await crypto.subtle.exportKey("spki", kp.publicKey);
    const privDer = await crypto.subtle.exportKey("pkcs8", kp.privateKey);
    const publicKeyB64 = abToBase64(pubDer);
    const privateKeyB64 = abToBase64(privDer);

    let resp;
    try {
      resp = await fetch(apiUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ public_key: publicKeyB64 }),
      });
    } catch {
      setSettingsOpen(true);
      throw new Error(
        `API (${apiUrl}) недоступен. Укажите рабочий URL API (например, Vercel) или вставьте свой WARP JSON в «Настройках».`
      );
    }

    const text = await resp.text();
    if (!resp.ok) {
      setSettingsOpen(true);
      const isStaticHostError =
        (resp.status === 405 || resp.status === 404) &&
        (text.toLowerCase().includes("<html") || text.includes("405 Not Allowed"));
      if (isStaticHostError) {
        throw new Error(
          `Этот хостинг (GitHub Pages) не поддерживает POST ${apiUrl} (HTTP ${resp.status}).\n` +
            `Чтобы автогенерация WARP работала прямо по ссылке — задеплойте этот же репозиторий на Vercel, либо укажите URL вашего API / вставьте свой WARP JSON в «Настройках».`
        );
      }
      let msg = text;
      try {
        msg = JSON.parse(text).error || text;
      } catch {}
      throw new Error(`Ошибка WARP (HTTP ${resp.status}): ${msg}`);
    }

    const data = JSON.parse(text);
    const alpn = el("opt-alpn")?.value || "h2";
    const sni = el("opt-sni")?.value.trim() || "cdn.jsdelivr.net";
    const port = alpn === "h3" ? 443 : 4443;

    const addresses = [data.ipv4];
    if (data.ipv6) addresses.push(data.ipv6);

    return JSON.stringify([
      {
        tag: "WARP MASQUE",
        protocol: "masque",
        settings: {
          address: data.endpoint_v4 || "162.159.198.2",
          port,
          remoteDNS: ["1.1.1.1", "1.0.0.1"],
        },
        streamSettings: {
          network: "masque",
          security: "tls",
          tlsSettings: {
            serverName: sni,
            alpn: [alpn],
          },
          masqueSettings: {
            warp: {
              privateKey: privateKeyB64,
              publicKey: data.endpoint_pub_key,
              address: addresses,
            },
          },
        },
      },
    ]);
  }

  async function handleGenerate(forceNewWarp = false) {
    if (busy) return;
    showError("");

    const proxyRaw = (lastProxyRaw || proxyInput?.value || "").trim();
    if (!proxyRaw) {
      showError("Вставьте ссылку vless:// или загрузите .json");
      proxyInput?.focus();
      return;
    }

    try {
      formatProxyBadge(proxyRaw);
      updateProxyValidation();
    } catch (e) {
      updateProxyValidation();
      showError(e.message || String(e));
      return;
    }

    const customWarp = warpInput?.value.trim();
    const needRegister = !customWarp && (forceNewWarp || !generatedWarpJson);

    if (needRegister) {
      busy = true;
      if (btnGenerate) {
        btnGenerate.disabled = true;
        btnGenerate.classList.add("is-loading");
      }
      if (btnNewWarp) btnNewWarp.disabled = true;
      const genLabel = btnGenerate?.querySelector(".btn-label") || btnGenerate;
      const prevText = genLabel ? genLabel.textContent : "";
      if (genLabel) genLabel.textContent = "WARP…";
      setStatus(warpBadge, "Регистрация WARP…");
      try {
        generatedWarpJson = await generateNewWarpAccount();
      } catch (e) {
        setStatus(warpBadge, "WARP не создан", "err");
        showError(e.message || String(e));
        busy = false;
        if (btnGenerate) {
          btnGenerate.disabled = false;
          btnGenerate.classList.remove("is-loading");
        }
        if (btnNewWarp) btnNewWarp.disabled = false;
        if (genLabel) genLabel.textContent = prevText;
        return;
      }
      busy = false;
      if (btnGenerate) {
        btnGenerate.disabled = false;
        btnGenerate.classList.remove("is-loading");
      }
      if (btnNewWarp) btnNewWarp.disabled = false;
      if (genLabel) genLabel.textContent = prevText;
    }

    rebuildFromCache();
    if (lastConfig) showSnack("Конфиг готов");
  }

  async function loadFileIntoProxyOrWarp(file) {
    if (!file) return;
    const text = (await file.text()).trim();
    let hasProxy = false;
    let hasWarp = false;
    try { formatProxyBadge(text); hasProxy = true; } catch {}
    try { formatWarpBadge(text); hasWarp = true; } catch {}

    if (hasWarp) {
      if (warpInput) warpInput.value = text;
      setSettingsOpen(true);
      setStatus(warpBadge, `WARP · ${formatWarpBadge(text)}`, "ok");
    }
    if (hasProxy) {
      lastProxyRaw = text;
      if (proxyInput) proxyInput.value = `[JSON: ${file.name}]`;
      updateProxyValidation();
    }
    if (!hasProxy && !hasWarp) {
      lastProxyRaw = text;
      if (proxyInput) proxyInput.value = `[JSON: ${file.name}]`;
      updateProxyValidation();
      showError("Файл не распознан как VLESS или MASQUE WARP");
      return;
    }
    if (hasProxy && getActiveWarpJson()) rebuildFromCache();
  }

  async function copyText(text) {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }

  settingsToggle?.addEventListener("click", () => {
    setSettingsOpen(!settingsDrawer?.classList.contains("is-open"));
  });

  proxyInput?.addEventListener("input", () => {
    lastProxyRaw = "";
    const raw = proxyInput.value.trim();
    if (raw.startsWith("{") || raw.startsWith("[")) {
      try {
        formatWarpBadge(raw);
        if (warpInput && !warpInput.value.trim()) warpInput.value = raw;
      } catch {}
    }
    updateProxyValidation();
    if (getActiveWarpJson() && raw) rebuildFromCache();
  });

  proxyInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      handleGenerate(false);
    }
  });

  el("proxy-file")?.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    await loadFileIntoProxyOrWarp(file);
  });

  el("warp-file")?.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (warpInput) warpInput.value = await file.text();
    rebuildFromCache();
  });

  warpInput?.addEventListener("input", rebuildFromCache);
  btnGenerate?.addEventListener("click", () => handleGenerate(false));
  btnNewWarp?.addEventListener("click", () => handleGenerate(true));

  btnClear?.addEventListener("click", () => {
    if (proxyInput) proxyInput.value = "";
    if (warpInput) warpInput.value = "";
    lastProxyRaw = "";
    generatedWarpJson = "";
    lastConfig = "";
    if (btnCopy) btnCopy.disabled = true;
    if (btnDownload) btnDownload.disabled = true;
    if (btnNewWarp) btnNewWarp.hidden = true;
    setStatus(proxyBadge, "");
    setStatus(warpBadge, "");
    showWarn([]);
    showError("");
    if (outputMeta) outputMeta.textContent = "";
    if (outputCode) outputCode.textContent = "";
  });

  document.querySelectorAll("#target-tabs .tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (currentTarget === btn.dataset.target) return;
      currentTarget = btn.dataset.target;
      updateTargetUI();
      rebuildFromCache();
    });
  });

  [
    "opt-name", "opt-log", "opt-alpn", "opt-sni", "opt-endpoint", "opt-port",
    "opt-host", "opt-buffer", "opt-maxconn", "opt-xpadding", "opt-interface",
    "opt-mtu", "opt-dns", "opt-ipv6", "opt-override-xmux", "opt-compact",
  ].forEach((id) => {
    const input = el(id);
    input?.addEventListener("input", rebuildFromCache);
    input?.addEventListener("change", rebuildFromCache);
  });

  btnCopy?.addEventListener("click", async () => {
    if (!lastConfig) return;
    try {
      await copyText(lastConfig);
      const copyLabel = btnCopy.querySelector(".btn-label") || btnCopy;
      const old = copyLabel.textContent;
      copyLabel.textContent = "Скопировано";
      showSnack("Скопировано");
      setTimeout(() => (copyLabel.textContent = old), 1400);
    } catch (e) {
      showError(`Не удалось скопировать: ${e.message || e}`);
    }
  });

  btnDownload?.addEventListener("click", () => {
    if (!lastConfig) return;
    const blob = new Blob([lastConfig + "\n"], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = lastFilename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showSnack(`Скачан ${lastFilename}`);
  });

  updateTargetUI();
  if (engineStatus) {
    engineStatus.textContent = "JS";
    engineStatus.className = "m3-chip badge-ok";
  }
})();
