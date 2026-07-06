"""
Cloudflare Tenant Health Check
Genera cf_health_check.html y cf_health_check.xlsx con:
  - Account summary
  - Score de buenas prácticas por zona (semáforo)
  - SSL/TLS, WAF, Security Level, Bot Protection por zona
  - Performance settings por zona
  - DNSSEC y DNS records
  - Analytics 7 días (requests, threats, bandwidth)
  - WAF / Firewall: rulesets por fase, reglas custom, managed WAF, rate limiting
  - Zero Trust (ZTNA): Access apps, políticas, tunnels, Gateway rules, IdPs
"""
import os, json, logging, math
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
import requests
import pandas as pd

load_dotenv()

# ---------------------------
# Configuración
# ---------------------------
CF_TOKEN   = os.getenv("CF_API_TOKEN", "").strip()
CF_EMAIL   = os.getenv("CF_API_EMAIL", "").strip()
CF_KEY     = os.getenv("CF_API_KEY", "").strip()
ACCOUNT_ID = os.getenv("CF_ACCOUNT_ID", "").strip()
ZONE_FILTER= os.getenv("CF_ZONE_FILTER", "").strip()
CLIENT_NAME= os.getenv("CF_CLIENT_NAME", "").strip()
OUT_HTML   = os.getenv("CF_OUT_HTML", "cf_health_check.html")
OUT_XLSX   = os.getenv("CF_OUT_XLSX", "cf_health_check.xlsx")

if not CF_TOKEN and not (CF_EMAIL and CF_KEY):
    raise SystemExit(
        "Definí CF_API_TOKEN (recomendado) o CF_API_EMAIL + CF_API_KEY en el .env"
    )

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

BASE = "https://api.cloudflare.com/client/v4"


# ---------------------------
# HTTP helpers
# ---------------------------
def _session() -> requests.Session:
    s = requests.Session()
    if CF_TOKEN:
        s.headers["Authorization"] = f"Bearer {CF_TOKEN}"
    else:
        s.headers["X-Auth-Email"] = CF_EMAIL
        s.headers["X-Auth-Key"]   = CF_KEY
    s.headers["Content-Type"] = "application/json"
    return s

SESSION = _session()

def cf_get(path: str, params: dict = None) -> dict:
    url = f"{BASE}{path}"
    r = SESSION.get(url, params=params, timeout=30)
    if r.status_code == 429:
        import time; time.sleep(2)
        r = SESSION.get(url, params=params, timeout=30)
    try:
        data = r.json()
    except Exception:
        return {"success": False, "errors": [{"message": r.text}], "result": None}
    if not data.get("success"):
        errs = data.get("errors", [])
        logging.warning("CF API %s → %s", path, errs)
    return data

def cf_get_all(path: str, params: dict = None) -> list:
    """Paginar automáticamente y retornar todos los results."""
    params = dict(params or {})
    params.setdefault("per_page", 100)
    page, results = 1, []
    while True:
        params["page"] = page
        data = cf_get(path, params)
        batch = data.get("result") or []
        results.extend(batch)
        ri = data.get("result_info") or {}
        total_pages = math.ceil((ri.get("total_count", 0)) / params["per_page"])
        if page >= total_pages or not batch:
            break
        page += 1
    return results


# ---------------------------
# Best-practice definitions
# ---------------------------
BEST_PRACTICES = {
    # ---- Security ----
    "ssl": {
        "label": "SSL Mode",
        "good":  ["full", "strict"],
        "warn":  ["flexible"],
        "bad":   ["off"],
        "tip":   "Usar 'Full (strict)' para cifrado extremo a extremo.",
        "category": "security",
    },
    "min_tls_version": {
        "label": "TLS mínimo",
        "good":  ["1.2", "1.3"],
        "warn":  [],
        "bad":   ["1.0", "1.1"],
        "tip":   "TLS 1.0 y 1.1 están obsoletos y son vulnerables.",
        "category": "security",
    },
    "tls_1_3": {
        "label": "TLS 1.3",
        "good":  ["on", "zrt"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "TLS 1.3 mejora rendimiento y seguridad.",
        "category": "security",
    },
    "always_use_https": {
        "label": "Siempre HTTPS",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Redirigir todo HTTP a HTTPS.",
        "category": "security",
    },
    "automatic_https_rewrites": {
        "label": "HTTPS Rewrites",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Convierte links HTTP inseguros en HTTPS automáticamente.",
        "category": "security",
    },
    "security_level": {
        "label": "Nivel de seguridad",
        "good":  ["medium", "high", "under_attack"],
        "warn":  ["low"],
        "bad":   ["essentially_off", "off"],
        "tip":   "Nivel bajo expone la zona a más ataques automatizados.",
        "category": "security",
    },
    "browser_check": {
        "label": "Browser Integrity Check",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Detecta bots inspeccionando la cabecera HTTP del visitante.",
        "category": "security",
    },
    "email_obfuscation": {
        "label": "Email Obfuscation",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Oculta emails en HTML para evitar scraping.",
        "category": "security",
    },
    "hotlink_protection": {
        "label": "Hotlink Protection",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Evita que otros sitios usen tus imágenes/recursos.",
        "category": "security",
    },
    "opportunistic_encryption": {
        "label": "Opportunistic Encryption",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Mejora la confidencialidad aún en sitios HTTP.",
        "category": "security",
    },
    "0rtt": {
        "label": "0-RTT",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Reduce latencia de conexiones TLS repetidas.",
        "category": "security",
    },
    # ---- Performance ----
    "brotli": {
        "label": "Compresión Brotli",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Brotli comprime mejor que gzip.",
        "category": "performance",
    },
    "http2": {
        "label": "HTTP/2",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "HTTP/2 permite multiplexación y reduce latencia.",
        "category": "performance",
    },
    "http3": {
        "label": "HTTP/3 (QUIC)",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "HTTP/3 mejora performance en redes con pérdida de paquetes.",
        "category": "performance",
    },
    "early_hints": {
        "label": "Early Hints (103)",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Permite al browser precargar recursos antes del 200.",
        "category": "performance",
    },
    "minify": {
        "label": "Minify (JS/CSS/HTML)",
        "good":  ["on"],   # tratado especialmente (es un objeto)
        "warn":  ["partial"],
        "bad":   ["off"],
        "tip":   "Minificar recursos reduce el tamaño de transferencia.",
        "category": "performance",
    },
    "rocket_loader": {
        "label": "Rocket Loader",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Carga JS de forma asíncrona para mejorar Time To Interactive.",
        "category": "performance",
    },
    "cache_level": {
        "label": "Cache Level",
        "good":  ["aggressive"],
        "warn":  ["basic", "simplified"],
        "bad":   ["bypass"],
        "tip":   "Cache 'aggressive' maximiza el hit rate.",
        "category": "performance",
    },
    # ---- Reliability ----
    "always_online": {
        "label": "Always Online",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "Sirve páginas cacheadas si el origen está caído.",
        "category": "reliability",
    },
    "ipv6": {
        "label": "IPv6",
        "good":  ["on"],
        "warn":  [],
        "bad":   ["off"],
        "tip":   "IPv6 es necesario para el futuro del internet.",
        "category": "reliability",
    },
}

SCORE_WEIGHT = {"good": 1.0, "warn": 0.5, "bad": 0.0, "unknown": None}

def evaluate_setting(key: str, value) -> dict:
    """Evalúa un setting contra las best practices. Retorna {status, label, value_str, tip}."""
    bp = BEST_PRACTICES.get(key)
    if not bp:
        return None

    # Minify es un objeto {"css":on/off, "html":on/off, "js":on/off}
    if key == "minify" and isinstance(value, dict):
        all_on    = all(v == "on" for v in value.values())
        some_on   = any(v == "on" for v in value.values())
        value_str = ", ".join(f"{k}: {v}" for k, v in value.items())
        status    = "good" if all_on else ("warn" if some_on else "bad")
        return {"status": status, "label": bp["label"], "value_str": value_str,
                "tip": bp["tip"], "category": bp["category"]}

    value_str = str(value).lower() if value is not None else "—"
    val_lower = value_str

    if val_lower in [str(v).lower() for v in bp["good"]]:
        status = "good"
    elif val_lower in [str(v).lower() for v in bp["bad"]]:
        status = "bad"
    elif val_lower in [str(v).lower() for v in bp["warn"]]:
        status = "warn"
    else:
        status = "unknown"

    return {"status": status, "label": bp["label"], "value_str": value_str,
            "tip": bp["tip"], "category": bp["category"]}


def score_zone(evaluations: list[dict]) -> dict:
    """Calcula el score de la zona (0-100) y cuenta good/warn/bad."""
    scored = [e for e in evaluations if e and e["status"] != "unknown"]
    if not scored:
        return {"score": 0, "good": 0, "warn": 0, "bad": 0}
    total  = sum(SCORE_WEIGHT[e["status"]] for e in scored)
    pct    = round(total / len(scored) * 100)
    return {
        "score": pct,
        "good":  sum(1 for e in scored if e["status"] == "good"),
        "warn":  sum(1 for e in scored if e["status"] == "warn"),
        "bad":   sum(1 for e in scored if e["status"] == "bad"),
    }


# ---------------------------
# Data fetching
# ---------------------------
def fetch_accounts() -> list[dict]:
    return cf_get_all("/accounts")

def fetch_zones(account_id: str = "") -> list[dict]:
    params = {}
    if account_id:
        params["account.id"] = account_id
    if ZONE_FILTER:
        params["name"] = ZONE_FILTER
    zones = cf_get_all("/zones", params)
    return zones

def fetch_zone_settings(zone_id: str) -> dict:
    """Retorna {setting_id: value} para todos los settings de la zona."""
    data = cf_get(f"/zones/{zone_id}/settings")
    result = data.get("result") or []
    return {item["id"]: item.get("value") for item in result}

def fetch_dnssec(zone_id: str) -> dict:
    data = cf_get(f"/zones/{zone_id}/dnssec")
    return data.get("result") or {}

def fetch_dns_records(zone_id: str) -> list[dict]:
    return cf_get_all(f"/zones/{zone_id}/dns_records")

def fetch_ssl_certs(zone_id: str) -> list[dict]:
    data = cf_get(f"/zones/{zone_id}/ssl/certificate_packs")
    return data.get("result") or []

def fetch_waf_rulesets(zone_id: str) -> list[dict]:
    data = cf_get(f"/zones/{zone_id}/rulesets")
    return data.get("result") or []

def fetch_firewall_rules(zone_id: str) -> list[dict]:
    """Intenta las dos APIs de reglas (legacy y nueva)."""
    rules = cf_get_all(f"/zones/{zone_id}/firewall/rules")
    if not rules:
        # Intentar rulesets phase http_request_firewall_custom
        rulesets = fetch_waf_rulesets(zone_id)
        for rs in rulesets:
            if rs.get("phase") in ("http_request_firewall_custom", "http_request_firewall_managed"):
                data = cf_get(f"/zones/{zone_id}/rulesets/{rs['id']}")
                for rule in (data.get("result", {}) or {}).get("rules", []):
                    rules.append({
                        "id":          rule.get("id",""),
                        "description": rule.get("description",""),
                        "expression":  rule.get("expression",""),
                        "action":      rule.get("action",""),
                        "enabled":     rule.get("enabled", True),
                        "paused":      not rule.get("enabled", True),
                    })
    return rules

def fetch_analytics(zone_id: str, days: int = 7) -> dict:
    """Retorna resumen de analytics vía GraphQL API (v1 REST fue deprecada)."""
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    until = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    query = """
    query($zone: String!, $since: String!, $until: String!) {
      viewer {
        zones(filter: {zoneTag: $zone}) {
          httpRequests1dGroups(
            filter: {date_geq: $since, date_lt: $until}
            orderBy: [date_ASC]
            limit: 30
          ) {
            dimensions { date }
            sum {
              requests
              cachedRequests
              bytes
              cachedBytes
              threats
              pageViews
            }
            uniq { uniques }
          }
        }
      }
    }"""
    payload = {
        "query": query,
        "variables": {"zone": zone_id, "since": since, "until": until}
    }
    url = f"{BASE}/graphql"
    r = SESSION.post(url, json=payload, timeout=30)
    try:
        data = r.json()
    except Exception:
        logging.warning("GraphQL analytics error: %s", r.text[:200])
        return _empty_analytics()

    zones = (data.get("data") or {}).get("viewer", {}).get("zones", [])
    if not zones or not zones[0].get("httpRequests1dGroups"):
        return _empty_analytics()

    groups = zones[0]["httpRequests1dGroups"]
    totals = {
        "requests": 0, "cached_requests": 0, "bytes": 0,
        "cached_bytes": 0, "threats": 0, "pageviews": 0, "uniques": 0
    }
    timeseries = []
    for g in groups:
        s = g.get("sum", {})
        u = g.get("uniq", {})
        totals["requests"]        += s.get("requests", 0)
        totals["cached_requests"] += s.get("cachedRequests", 0)
        totals["bytes"]           += s.get("bytes", 0)
        totals["cached_bytes"]    += s.get("cachedBytes", 0)
        totals["threats"]         += s.get("threats", 0)
        totals["pageviews"]       += s.get("pageViews", 0)
        totals["uniques"]         += u.get("uniques", 0)
        timeseries.append({
            "date":     g["dimensions"]["date"],
            "requests": s.get("requests", 0),
            "threats":  s.get("threats", 0),
            "bytes":    s.get("bytes", 0),
        })

    return {
        "requests_total":    totals["requests"],
        "requests_cached":   totals["cached_requests"],
        "bandwidth_total":   totals["bytes"],
        "bandwidth_cached":  totals["cached_bytes"],
        "threats_total":     totals["threats"],
        "pageviews_total":   totals["pageviews"],
        "uniques_total":     totals["uniques"],
        "timeseries":        timeseries,
    }

def _empty_analytics() -> dict:
    return {
        "requests_total": 0, "requests_cached": 0,
        "bandwidth_total": 0, "bandwidth_cached": 0,
        "threats_total": 0, "pageviews_total": 0, "uniques_total": 0,
        "timeseries": [],
    }

def fetch_rate_limits(zone_id: str) -> list[dict]:
    return cf_get_all(f"/zones/{zone_id}/rate_limits")

def fetch_page_rules(zone_id: str) -> list[dict]:
    return cf_get_all(f"/zones/{zone_id}/pagerules", {"status": "active"})

def fetch_account_members(account_id: str) -> list[dict]:
    return cf_get_all(f"/accounts/{account_id}/members")


# ---------------------------
# WAF Capa 7 — Security Rules
# ---------------------------
# Solo las fases que el usuario configura en Security > Security rules
WAF_PHASES = {
    "http_request_firewall_custom":   "Custom Rules",
    "http_ratelimit":                 "Rate Limiting Rules",
    "http_request_firewall_managed":  "Managed Rules",
}

def fetch_waf_l7(zone_id: str) -> dict:
    """Retorna WAF capa 7 organizado como lo muestra el dashboard de Cloudflare:
    Custom Rules, Rate Limiting, Managed Rules, IP Access Rules, DDoS config."""
    rulesets = cf_get(f"/zones/{zone_id}/rulesets")
    result = rulesets.get("result") or []

    waf = {
        "custom_rules":      [],   # http_request_firewall_custom
        "rate_limiting":     [],   # http_ratelimit
        "managed_rules":     [],   # http_request_firewall_managed (resumen, no las 958)
        "ip_access_rules":   [],   # endpoint separado
        "ddos_config":       [],   # ddos_l7 — solo resumen
    }

    for rs in result:
        phase = rs.get("phase", "")

        if phase == "http_request_firewall_custom":
            # Custom rules — traer detalle completo
            rs_detail = cf_get(f"/zones/{zone_id}/rulesets/{rs['id']}")
            rules = (rs_detail.get("result") or {}).get("rules") or []
            waf["custom_rules"] = [{
                "id":          r.get("id",""),
                "description": r.get("description",""),
                "expression":  r.get("expression",""),
                "action":      r.get("action",""),
                "enabled":     r.get("enabled", True),
            } for r in rules]

        elif phase == "http_ratelimit":
            # Rate limiting — traer detalle completo
            rs_detail = cf_get(f"/zones/{zone_id}/rulesets/{rs['id']}")
            rules = (rs_detail.get("result") or {}).get("rules") or []
            waf["rate_limiting"] = [{
                "id":          r.get("id",""),
                "description": r.get("description",""),
                "expression":  r.get("expression",""),
                "action":      r.get("action",""),
                "enabled":     r.get("enabled", True),
                "ratelimit":   r.get("ratelimit", {}),
            } for r in rules]

        elif phase == "http_request_firewall_managed":
            # Managed rules — solo mostrar los rulesets habilitados, NO las reglas individuales
            rs_detail = cf_get(f"/zones/{zone_id}/rulesets/{rs['id']}")
            rules = (rs_detail.get("result") or {}).get("rules") or []
            for r in rules:
                # Cada "regla" acá es un deploy de un managed ruleset (OWASP, CF Managed, etc)
                ap = r.get("action_parameters") or {}
                overrides = ap.get("overrides") or {}
                override_count = len(overrides.get("rules") or [])
                managed_name = r.get("description","") or r.get("ref","") or r.get("id","")[:12]
                # Buscar el nombre del managed ruleset referenciado
                if ap.get("id"):
                    managed_name = ap.get("id","")[:12]  # Managed ruleset ID
                waf["managed_rules"].append({
                    "id":             r.get("id",""),
                    "description":    r.get("description","") or "Managed Ruleset",
                    "action":         r.get("action","execute"),
                    "enabled":        r.get("enabled", True),
                    "ref":            r.get("ref",""),
                    "ruleset_id":     ap.get("id",""),
                    "overrides":      override_count,
                    "status":         overrides.get("action","") or overrides.get("enabled",""),
                })

        elif phase == "ddos_l7":
            # DDoS L7 — solo contar reglas activas como resumen
            rs_detail = cf_get(f"/zones/{zone_id}/rulesets/{rs['id']}")
            rules = (rs_detail.get("result") or {}).get("rules") or []
            active = sum(1 for r in rules if r.get("enabled", True))
            waf["ddos_config"] = [{
                "description": f"DDoS L7 Protection",
                "total_rules": len(rules),
                "active_rules": active,
                "enabled": active > 0,
            }]

    # IP Access Rules — endpoint separado
    ip_rules = cf_get_all(f"/zones/{zone_id}/firewall/access_rules/rules")
    waf["ip_access_rules"] = [{
        "id":            r.get("id",""),
        "mode":          r.get("mode",""),     # block, challenge, whitelist, js_challenge
        "target":        (r.get("configuration") or {}).get("target",""),
        "value":         (r.get("configuration") or {}).get("value",""),
        "notes":         r.get("notes",""),
        "created_on":    (r.get("created_on") or "")[:10],
    } for r in ip_rules]

    return waf


# Para mantener compatibilidad con el resto del código
def fetch_waf_detailed(zone_id: str) -> list[dict]:
    """Wrapper — ya no se usa para el HTML, solo para compatibilidad."""
    return []


# ---------------------------
# Zero Trust / ZTNA
# ---------------------------
def fetch_access_apps(account_id: str) -> list[dict]:
    """Access Applications."""
    data = cf_get(f"/accounts/{account_id}/access/apps")
    return data.get("result") or []

def fetch_access_app_policies(account_id: str, app_id: str) -> list[dict]:
    """Policies para una Access Application."""
    data = cf_get(f"/accounts/{account_id}/access/apps/{app_id}/policies")
    return data.get("result") or []

def fetch_access_groups(account_id: str) -> list[dict]:
    """Access Groups (reusable policy groups)."""
    data = cf_get(f"/accounts/{account_id}/access/groups")
    return data.get("result") or []

def fetch_access_idps(account_id: str) -> list[dict]:
    """Identity Providers configurados."""
    data = cf_get(f"/accounts/{account_id}/access/identity_providers")
    return data.get("result") or []

def fetch_tunnels(account_id: str) -> list[dict]:
    """Cloudflare Tunnels."""
    data = cf_get(f"/accounts/{account_id}/cfd_tunnel", {"is_deleted": "false"})
    return data.get("result") or []

def fetch_gateway_rules(account_id: str) -> list[dict]:
    """Gateway policies (HTTP/DNS/Network filtering)."""
    data = cf_get(f"/accounts/{account_id}/gateway/rules")
    return data.get("result") or []

def fetch_gateway_locations(account_id: str) -> list[dict]:
    """Gateway locations (DNS endpoints)."""
    data = cf_get(f"/accounts/{account_id}/gateway/locations")
    return data.get("result") or []

def fetch_gateway_categories(account_id: str) -> dict:
    """Gateway configuration (logging, block page, etc.)."""
    data = cf_get(f"/accounts/{account_id}/gateway/configuration")
    return data.get("result") or {}

def fetch_zt_devices(account_id: str) -> list[dict]:
    """WARP enrolled devices."""
    data = cf_get(f"/accounts/{account_id}/devices", {"per_page": 100})
    return data.get("result") or []

def fetch_zt_seats(account_id: str) -> dict:
    """Zero Trust seat usage."""
    data = cf_get(f"/accounts/{account_id}/access/seats")
    return data.get("result") or {}

def process_zero_trust(account_id: str) -> dict:
    """Recopila toda la info de Zero Trust para una cuenta."""
    if not account_id:
        return _empty_zt()

    logging.info("  Cargando Zero Trust / ZTNA...")

    # Access Apps + sus policies
    apps = fetch_access_apps(account_id)
    logging.info("    Access Apps: %d", len(apps))
    apps_with_policies = []
    for app in apps:
        app_id = app.get("id","")
        policies = fetch_access_app_policies(account_id, app_id) if app_id else []
        apps_with_policies.append({
            "id":          app_id,
            "name":        app.get("name",""),
            "domain":      app.get("domain",""),
            "type":        app.get("type",""),
            "session_duration": app.get("session_duration",""),
            "aud":         app.get("aud","")[:12] + "..." if app.get("aud") else "",
            "created":     (app.get("created_at") or "")[:10],
            "updated":     (app.get("updated_at") or "")[:10],
            "visible":     app.get("app_launcher_visible", True),
            "auto_redirect": app.get("auto_redirect_to_identity", False),
            "policies":    [{
                "id":       p.get("id",""),
                "name":     p.get("name",""),
                "decision": p.get("decision",""),
                "precedence": p.get("precedence",0),
                "include":  [_summarize_rule(r) for r in (p.get("include") or [])],
                "exclude":  [_summarize_rule(r) for r in (p.get("exclude") or [])],
                "require":  [_summarize_rule(r) for r in (p.get("require") or [])],
            } for p in policies],
            "policies_count": len(policies),
        })

    # Groups
    groups = fetch_access_groups(account_id)
    logging.info("    Access Groups: %d", len(groups))

    # Identity Providers
    idps = fetch_access_idps(account_id)
    logging.info("    Identity Providers: %d", len(idps))

    # Tunnels
    tunnels_raw = fetch_tunnels(account_id)
    tunnels = [{
        "id":          t.get("id",""),
        "name":        t.get("name",""),
        "status":      t.get("status",""),
        "created":     (t.get("created_at") or "")[:10],
        "connections": len(t.get("connections") or []),
        "conn_details": [{
            "colo":    c.get("colo_name",""),
            "is_pending_reconnect": c.get("is_pending_reconnect", False),
            "origin_ip": c.get("origin_ip",""),
            "opened_at": (c.get("opened_at") or "")[:19],
        } for c in (t.get("connections") or [])[:5]],
    } for t in tunnels_raw]
    logging.info("    Tunnels: %d", len(tunnels))

    # Gateway
    gw_rules = fetch_gateway_rules(account_id)
    gw_locations = fetch_gateway_locations(account_id)
    logging.info("    Gateway Rules: %d, Locations: %d", len(gw_rules), len(gw_locations))

    gw_rules_parsed = [{
        "id":          r.get("id",""),
        "name":        r.get("name",""),
        "action":      r.get("action",""),
        "enabled":     r.get("enabled", True),
        "filters":     r.get("filters", []),
        "traffic":     r.get("traffic",""),
        "precedence":  r.get("precedence",0),
        "description": r.get("description",""),
    } for r in gw_rules]

    # Devices (WARP)
    devices = fetch_zt_devices(account_id)
    logging.info("    WARP Devices: %d", len(devices))

    devices_summary = {
        "total": len(devices),
        "by_platform": {},
        "by_version": {},
        "active": 0,
    }
    for d in devices:
        plat = d.get("device_type","unknown")
        devices_summary["by_platform"][plat] = devices_summary["by_platform"].get(plat,0) + 1
        ver = d.get("version","unknown")
        devices_summary["by_version"][ver] = devices_summary["by_version"].get(ver,0) + 1
        if d.get("last_seen"):
            devices_summary["active"] += 1

    return {
        "apps":           apps_with_policies,
        "groups":         [{"id": g.get("id",""), "name": g.get("name",""),
                           "count": len(g.get("include") or [])} for g in groups],
        "idps":           [{"id": i.get("id",""), "name": i.get("name",""),
                           "type": i.get("type","")} for i in idps],
        "tunnels":        tunnels,
        "gw_rules":       gw_rules_parsed,
        "gw_locations":   [{"id": l.get("id",""), "name": l.get("name",""),
                           "networks": l.get("networks",[])} for l in gw_locations],
        "devices":        devices_summary,
    }

def _empty_zt() -> dict:
    return {"apps":[], "groups":[], "idps":[], "tunnels":[],
            "gw_rules":[], "gw_locations":[], "devices":{"total":0,"by_platform":{},"by_version":{},"active":0}}

def _summarize_rule(rule: dict) -> str:
    """Resume una regla de Access policy include/exclude/require."""
    if "email" in rule:
        return f"Email: {rule['email'].get('email','')}"
    if "email_domain" in rule:
        return f"Domain: {rule['email_domain'].get('domain','')}"
    if "everyone" in rule:
        return "Everyone"
    if "group" in rule:
        return f"Group: {rule['group'].get('name', rule['group'].get('id',''))}"
    if "ip" in rule:
        return f"IP: {rule['ip'].get('ip','')}"
    if "certificate" in rule:
        return "mTLS Certificate"
    if "service_token" in rule:
        return "Service Token"
    if "any_valid_service_token" in rule:
        return "Any Valid Service Token"
    if "login_method" in rule:
        return f"Login: {rule['login_method'].get('id','')}"
    if "device_posture" in rule:
        return f"Device Posture: {rule['device_posture'].get('integration_uid','')[:8]}"
    if "geo" in rule:
        return f"Country: {rule['geo'].get('country_code','')}"
    if "gsuite" in rule:
        return f"GSuite: {rule['gsuite'].get('email','')}"
    if "okta" in rule:
        return f"Okta: {rule['okta'].get('name','')}"
    if "saml" in rule:
        return f"SAML: {rule['saml'].get('attribute_name','')}"
    if "azure_ad" in rule:
        return f"AzureAD: {rule['azure_ad'].get('name', rule['azure_ad'].get('id',''))}"
    if "external_evaluation" in rule:
        return "External Evaluation"
    return str(list(rule.keys())[:2])


# ---------------------------
# Process one zone
# ---------------------------
def process_zone(zone: dict) -> dict:
    zid  = zone["id"]
    name = zone["name"]
    logging.info("  Procesando zona: %s", name)

    settings     = fetch_zone_settings(zid)
    dnssec       = fetch_dnssec(zid)
    dns_records  = fetch_dns_records(zid)
    ssl_certs    = fetch_ssl_certs(zid)
    fw_rules     = fetch_firewall_rules(zid)
    waf_l7       = fetch_waf_l7(zid)
    analytics    = fetch_analytics(zid)
    rate_limits  = fetch_rate_limits(zid)
    page_rules   = fetch_page_rules(zid)

    # Evaluaciones de best practices
    evaluations = []
    for key in BEST_PRACTICES:
        if key in settings:
            ev = evaluate_setting(key, settings[key])
            if ev:
                ev["setting_id"] = key
                ev["raw_value"]  = settings[key]
                evaluations.append(ev)

    # DNSSEC
    dnssec_status = dnssec.get("status","unknown")
    dnssec_good   = dnssec_status == "active"
    evaluations.append({
        "setting_id":  "dnssec",
        "label":       "DNSSEC",
        "status":      "good" if dnssec_good else ("warn" if dnssec_status == "pending" else "bad"),
        "value_str":   dnssec_status,
        "raw_value":   dnssec_status,
        "tip":         "DNSSEC protege contra DNS spoofing y cache poisoning.",
        "category":    "security",
    })

    # WAF (via rulesets)
    waf_rulesets = fetch_waf_rulesets(zid)
    managed_waf  = any("managed" in (rs.get("phase","") + rs.get("name","")).lower()
                        for rs in waf_rulesets)
    waf_status   = settings.get("waf")  # puede no existir en todos los planes
    if waf_status is None and not managed_waf:
        pass  # no sabemos
    else:
        ev_waf = evaluate_setting("waf", waf_status if waf_status is not None
                                  else ("on" if managed_waf else "off"))
        if ev_waf:
            ev_waf["setting_id"] = "waf"
            evaluations.append(ev_waf)

    # SPF/DMARC/DKIM
    spf_records   = [r for r in dns_records if r.get("type")=="TXT" and "v=spf1" in (r.get("content","")).lower()]
    dmarc_records = [r for r in dns_records if r.get("type")=="TXT" and "_dmarc" in (r.get("name","")).lower()]
    dkim_records  = [r for r in dns_records if r.get("type")=="TXT" and "domainkey" in (r.get("name","")).lower()]
    for label, key, records, tip in [
        ("SPF record",   "spf",   spf_records,   "Configura v=spf1 para prevenir email spoofing."),
        ("DMARC record", "dmarc", dmarc_records, "DMARC define la política para emails que fallan SPF/DKIM."),
        ("DKIM record",  "dkim",  dkim_records,  "DKIM firma digitalmente los emails salientes."),
    ]:
        evaluations.append({
            "setting_id": key,
            "label":      label,
            "status":     "good" if records else "bad",
            "value_str":  f"{len(records)} registro(s)" if records else "no encontrado",
            "raw_value":  len(records),
            "tip":        tip,
            "category":   "security",
        })

    score = score_zone(evaluations)

    # DNS record summary
    dns_by_type = {}
    for r in dns_records:
        t = r.get("type","?")
        dns_by_type[t] = dns_by_type.get(t, 0) + 1

    # Traffic trend (daily)
    trend_dates     = [ts.get("date","") for ts in analytics.get("timeseries",[])]
    trend_requests  = [ts.get("requests",0) for ts in analytics.get("timeseries",[])]
    trend_threats   = [ts.get("threats",0) for ts in analytics.get("timeseries",[])]

    return {
        "id":           zid,
        "name":         name,
        "status":       zone.get("status",""),
        "plan":         (zone.get("plan") or {}).get("name",""),
        "settings":     settings,
        "evaluations":  evaluations,
        "score":        score,
        "dnssec":       dnssec,
        "dns_records":  dns_records,
        "dns_by_type":  dns_by_type,
        "ssl_certs":    ssl_certs,
        "fw_rules":     fw_rules,
        "analytics":    analytics,
        "rate_limits":  rate_limits,
        "page_rules":   page_rules,
        "trend_dates":  trend_dates,
        "trend_requests": trend_requests,
        "trend_threats":  trend_threats,
        "waf_rulesets": waf_rulesets,
        "waf_l7":       waf_l7,
        "spf":   spf_records,
        "dmarc": dmarc_records,
        "dkim":  dkim_records,
    }


# ---------------------------
# HTML helpers
# ---------------------------
def _safe_json(obj) -> str:
    if isinstance(obj, pd.DataFrame):
        if obj.empty: return "[]"
        df2 = obj.copy()
        df2 = df2.where(pd.notnull(df2), None)
        return json.dumps(df2.to_dict(orient="records"), default=str)
    return json.dumps(obj, default=str)

def _bytes_human(b: int) -> str:
    for unit in ["B","KB","MB","GB","TB"]:
        if abs(b) < 1024: return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} PB"

def _score_color(score: int) -> str:
    if score >= 80: return "#28a745"
    if score >= 60: return "#ffc107"
    return "#dc3545"

def _status_badge(status: str) -> str:
    colors = {"good":"#28a745","warn":"#ffc107","bad":"#dc3545","unknown":"#6c757d"}
    icons  = {"good":"✓","warn":"⚠","bad":"✗","unknown":"—"}
    c = colors.get(status,"#6c757d")
    i = icons.get(status,"—")
    return f'<span style="color:{c};font-weight:700">{i}</span>'

def _eval_table_html(evaluations: list[dict], category: str = None) -> str:
    rows = [e for e in evaluations
            if e and (category is None or e.get("category") == category)]
    if not rows:
        return "<p class='text-muted'>Sin datos</p>"
    html_rows = []
    for e in rows:
        badge = _status_badge(e["status"])
        tip   = f'<small class="text-muted d-block">{e["tip"]}</small>' if e.get("tip") else ""
        cls   = {"good":"","warn":"table-warning","bad":"table-danger","unknown":""}[e["status"]]
        html_rows.append(
            f'<tr class="{cls}"><td>{badge}</td>'
            f'<td><strong>{e["label"]}</strong>{tip}</td>'
            f'<td><code>{e["value_str"]}</code></td></tr>'
        )
    return (
        '<table class="table table-sm table-bordered mb-0" style="font-size:.82rem">'
        '<thead class="table-dark"><tr><th>✓</th><th>Setting</th><th>Valor</th></tr></thead>'
        '<tbody>' + "".join(html_rows) + '</tbody></table>'
    )


# ---------------------------
# Recomendaciones y mitigaciones
# ---------------------------
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLORS = {
    "critical": "#7d1128", "high": "#dc3545", "medium": "#fd7e14",
    "low": "#ffc107", "info": "#0dcaf0",
}
SEVERITY_BG = {
    "critical": "rgba(125,17,40,.1)", "high": "rgba(220,53,69,.08)",
    "medium": "rgba(253,126,20,.08)", "low": "rgba(255,193,7,.06)", "info": "rgba(13,202,240,.06)",
}

# ---------------------------
# Roadmap — fases de implementación
# ---------------------------
# Cruce impacto (severidad) x esfuerzo → cuándo conviene abordar cada hallazgo.
PHASES = {
    "quick":   {"label": "Quick Wins",    "window": "0–2 semanas",  "color": "#28a745",
                "desc": "Alto impacto y bajo esfuerzo: hacerlo primero."},
    "corto":   {"label": "Corto Plazo",   "window": "2–4 semanas",  "color": "#fd7e14",
                "desc": "Alto impacto: prioritario aunque requiera coordinación."},
    "mediano": {"label": "Mediano Plazo", "window": "1–3 meses",    "color": "#0d6efd",
                "desc": "Impacto medio o mayor esfuerzo: planificar en el próximo trimestre."},
    "largo":   {"label": "Largo Plazo",   "window": "3–6 meses",    "color": "#6c757d",
                "desc": "Impacto bajo: mejoras incrementales, sin urgencia."},
}
PHASE_ORDER = ["quick", "corto", "mediano", "largo"]

def _roadmap_phase(severity: str, effort: str) -> str:
    impact = "alto" if severity in ("critical", "high") else ("medio" if severity == "medium" else "bajo")
    if impact == "bajo":
        return "largo"
    if effort == "bajo":
        return "quick"
    if impact == "alto":
        return "corto"
    return "mediano"


def generate_recommendations(zones_data: list[dict], zt_data: dict) -> list[dict]:
    """Analiza toda la data recopilada y genera recomendaciones priorizadas."""
    recs = []

    for z in zones_data:
        zone = z["name"]
        waf  = z.get("waf_l7", {})
        evals = z.get("evaluations", [])
        settings = z.get("settings", {})

        # ---- SSL/TLS ----
        ssl_mode = str(settings.get("ssl","")).lower()
        if ssl_mode in ("off", ""):
            recs.append({"severity":"critical", "effort":"bajo", "category":"SSL/TLS", "zone":zone,
                "title": "SSL deshabilitado",
                "detail": "El tráfico entre visitantes y Cloudflare no está cifrado.",
                "mitigation": "Activar SSL modo 'Full (strict)' en SSL/TLS → Overview. Requiere un certificado válido en el origen."})
        elif ssl_mode == "flexible":
            recs.append({"severity":"high", "effort":"medio", "category":"SSL/TLS", "zone":zone,
                "title": "SSL en modo Flexible — tráfico al origen sin cifrar",
                "detail": "El tráfico entre Cloudflare y el servidor origen viaja en texto plano (HTTP), permitiendo MITM en ese tramo.",
                "mitigation": "Cambiar a 'Full (strict)'. Instalar un certificado de origen (Cloudflare Origin CA es gratuito) en el servidor web."})
        elif ssl_mode == "full":
            recs.append({"severity":"medium", "effort":"medio", "category":"SSL/TLS", "zone":zone,
                "title": "SSL en modo Full — sin validación de certificado de origen",
                "detail": "Cloudflare conecta por HTTPS al origen pero no valida el certificado. Un atacante podría interceptar con un certificado autofirmado.",
                "mitigation": "Cambiar a 'Full (strict)' para validar el certificado del origen. Usar Cloudflare Origin CA si no tenés un certificado público."})

        min_tls = str(settings.get("min_tls_version","")).lower()
        if min_tls in ("1.0", "1.1"):
            recs.append({"severity":"high", "effort":"bajo", "category":"SSL/TLS", "zone":zone,
                "title": f"TLS mínimo en {min_tls} — versiones obsoletas y vulnerables",
                "detail": f"TLS {min_tls} tiene vulnerabilidades conocidas (BEAST, POODLE). PCI DSS requiere TLS 1.2+.",
                "mitigation": "En SSL/TLS → Edge Certificates, cambiar 'Minimum TLS Version' a 1.2."})

        if str(settings.get("always_use_https","")).lower() != "on":
            recs.append({"severity":"high", "effort":"bajo", "category":"SSL/TLS", "zone":zone,
                "title": "Always Use HTTPS deshabilitado",
                "detail": "Los visitantes pueden acceder al sitio por HTTP sin ser redirigidos a HTTPS.",
                "mitigation": "Activar 'Always Use HTTPS' en SSL/TLS → Edge Certificates."})

        if str(settings.get("automatic_https_rewrites","")).lower() != "on":
            recs.append({"severity":"medium", "effort":"bajo", "category":"SSL/TLS", "zone":zone,
                "title": "HTTPS Rewrites deshabilitado",
                "detail": "Links HTTP embebidos en el HTML no se convierten a HTTPS, causando mixed content warnings.",
                "mitigation": "Activar 'Automatic HTTPS Rewrites' en SSL/TLS → Edge Certificates."})

        # ---- WAF / Firewall ----
        custom_rules = waf.get("custom_rules", [])
        managed_rules = waf.get("managed_rules", [])
        rate_limiting = waf.get("rate_limiting", [])
        ip_access = waf.get("ip_access_rules", [])

        active_managed = sum(1 for r in managed_rules if r.get("enabled", True))
        if not managed_rules or active_managed == 0:
            recs.append({"severity":"critical", "effort":"bajo", "category":"WAF", "zone":zone,
                "title": "Sin WAF Managed Rules activas",
                "detail": "La zona no tiene protección WAF contra ataques comunes (SQLi, XSS, RCE, LFI). Todo el tráfico malicioso pasa sin inspección.",
                "mitigation": "En Security → WAF → Managed rules, activar 'Cloudflare Managed Ruleset' y 'Cloudflare OWASP Core Ruleset'. Empezar con acción 'Log' para evaluar falsos positivos antes de pasar a 'Block'."})

        if not custom_rules:
            recs.append({"severity":"medium", "effort":"medio", "category":"WAF", "zone":zone,
                "title": "Sin Custom Rules de WAF",
                "detail": "No hay reglas personalizadas para proteger endpoints específicos o bloquear patrones de ataque conocidos para esta aplicación.",
                "mitigation": "Crear reglas custom para: bloquear acceso a rutas admin desde IPs no autorizadas, bloquear user agents maliciosos, proteger endpoints de login contra brute force."})

        if not rate_limiting:
            recs.append({"severity":"high", "effort":"medio", "category":"WAF", "zone":zone,
                "title": "Sin Rate Limiting configurado",
                "detail": "No hay protección contra ataques de fuerza bruta, credential stuffing o abuso de APIs. Un atacante puede enviar requests ilimitados.",
                "mitigation": "En Security → WAF → Rate limiting, crear reglas para: login endpoints (ej: 5 req/min por IP), APIs (ej: 100 req/min por IP), formularios de contacto."})

        if not ip_access:
            recs.append({"severity":"low", "effort":"bajo", "category":"WAF", "zone":zone,
                "title": "Sin IP Access Rules",
                "detail": "No hay IPs bloqueadas ni allowlists configuradas. Útil para bloquear IPs maliciosas conocidas o restringir acceso admin.",
                "mitigation": "Considerar agregar reglas de IP access para: bloquear rangos de IPs de países no relevantes, whitelist de IPs de oficina para paneles admin."})

        # ---- DNS / Email Security ----
        spf = z.get("spf", [])
        dmarc = z.get("dmarc", [])
        dkim = z.get("dkim", [])
        dnssec = z.get("dnssec", {})

        if not spf:
            recs.append({"severity":"high", "effort":"bajo", "category":"Email Security", "zone":zone,
                "title": "Sin registro SPF — vulnerable a email spoofing",
                "detail": "Cualquier servidor puede enviar emails suplantando el dominio. Los atacantes pueden usarlo para phishing.",
                "mitigation": "Agregar registro TXT en la raíz del dominio: 'v=spf1 include:_spf.google.com ~all' (ajustar según tu proveedor de email). Si no se usa email: 'v=spf1 -all'."})

        if not dmarc:
            recs.append({"severity":"high", "effort":"medio", "category":"Email Security", "zone":zone,
                "title": "Sin registro DMARC",
                "detail": "Sin DMARC, no hay política definida para emails que fallan SPF/DKIM. Los proveedores no saben qué hacer con emails sospechosos.",
                "mitigation": "Agregar registro TXT en _dmarc.{zone}: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@{zone}'. Empezar con p=none para monitorear."})

        if not dkim:
            recs.append({"severity":"medium", "effort":"medio", "category":"Email Security", "zone":zone,
                "title": "Sin registro DKIM",
                "detail": "Los emails salientes no están firmados digitalmente. Reduce la confianza y puede afectar la entrega.",
                "mitigation": "Configurar DKIM en el proveedor de email (Google Workspace, M365, etc.) y publicar la clave pública como registro TXT en DNS."})

        if dnssec.get("status") != "active":
            recs.append({"severity":"medium", "effort":"bajo", "category":"DNS", "zone":zone,
                "title": f"DNSSEC no activo (estado: {dnssec.get('status','desconocido')})",
                "detail": "Sin DNSSEC, las respuestas DNS pueden ser falsificadas (DNS spoofing/cache poisoning).",
                "mitigation": "Activar DNSSEC en DNS → Settings. Cloudflare lo configura automáticamente, solo necesitás agregar el registro DS en el registrar."})

        # ---- Performance ----
        if str(settings.get("http3","")).lower() != "on":
            recs.append({"severity":"low", "effort":"bajo", "category":"Performance", "zone":zone,
                "title": "HTTP/3 (QUIC) deshabilitado",
                "detail": "HTTP/3 reduce latencia especialmente en redes móviles y conexiones con pérdida de paquetes.",
                "mitigation": "Activar HTTP/3 en Network → HTTP/3 (QUIC). No tiene contraindicaciones."})

        if str(settings.get("brotli","")).lower() != "on":
            recs.append({"severity":"low", "effort":"bajo", "category":"Performance", "zone":zone,
                "title": "Compresión Brotli deshabilitada",
                "detail": "Brotli comprime 15-25% mejor que gzip, reduciendo tiempos de carga.",
                "mitigation": "Activar Brotli en Speed → Optimization → Content Optimization."})

        if str(settings.get("early_hints","")).lower() != "on":
            recs.append({"severity":"info", "effort":"bajo", "category":"Performance", "zone":zone,
                "title": "Early Hints (103) deshabilitado",
                "detail": "Early Hints permite al browser precargar recursos antes de que el servidor responda.",
                "mitigation": "Activar Early Hints en Speed → Optimization → Content Optimization."})

        # Minify
        minify = settings.get("minify", {})
        if isinstance(minify, dict):
            if not all(v == "on" for v in minify.values()):
                recs.append({"severity":"low", "effort":"bajo", "category":"Performance", "zone":zone,
                    "title": "Minificación parcial o deshabilitada",
                    "detail": f"Minify actual: {', '.join(f'{k}={v}' for k,v in minify.items())}. Minificar reduce el tamaño de transferencia.",
                    "mitigation": "Activar minificación de JS, CSS y HTML en Speed → Optimization → Content Optimization."})

        # ---- Security settings ----
        sec_level = str(settings.get("security_level","")).lower()
        if sec_level in ("essentially_off", "off"):
            recs.append({"severity":"high", "effort":"bajo", "category":"Security", "zone":zone,
                "title": f"Nivel de seguridad en '{sec_level}'",
                "detail": "El challenge de Cloudflare está deshabilitado. Los bots y atacantes no reciben ningún challenge.",
                "mitigation": "Cambiar Security Level a 'Medium' o 'High' en Security → Settings."})

        if str(settings.get("browser_check","")).lower() != "on":
            recs.append({"severity":"medium", "effort":"bajo", "category":"Security", "zone":zone,
                "title": "Browser Integrity Check deshabilitado",
                "detail": "No se inspeccionan las cabeceras HTTP para detectar bots.",
                "mitigation": "Activar 'Browser Integrity Check' en Security → Settings."})

    # ---- Zero Trust ----
    zt = zt_data or {}
    apps = zt.get("apps", [])
    tunnels = zt.get("tunnels", [])
    gw_rules = zt.get("gw_rules", [])
    idps = zt.get("idps", [])
    devices = zt.get("devices", {})

    # Apps sin políticas
    apps_no_policy = [a for a in apps if a.get("policies_count",0) == 0]
    if apps_no_policy:
        names = ", ".join(a.get("name","?") for a in apps_no_policy[:5])
        recs.append({"severity":"critical", "effort":"medio", "category":"Zero Trust", "zone":"Account",
            "title": f"{len(apps_no_policy)} Access App(s) sin políticas de acceso",
            "detail": f"Las siguientes apps no tienen políticas: {names}. Sin políticas, la app puede ser accesible sin autenticación.",
            "mitigation": "Para cada app, crear al menos una política con decisión 'Allow' que requiera autenticación vía el IdP configurado."})

    # Tunnels down
    tunnels_down = [t for t in tunnels if t.get("status") not in ("healthy", "")]
    if tunnels_down:
        names = ", ".join(t.get("name","?") for t in tunnels_down)
        recs.append({"severity":"high", "effort":"medio", "category":"Zero Trust", "zone":"Account",
            "title": f"{len(tunnels_down)} Tunnel(s) no saludable(s)",
            "detail": f"Tunnels con problemas: {names}. Las aplicaciones que dependen de estos tunnels pueden no ser accesibles.",
            "mitigation": "Verificar el servicio cloudflared en el servidor origen. Revisar logs con 'cloudflared tunnel info'. Reiniciar el connector si es necesario."})

    # Sin Gateway rules
    active_gw = sum(1 for r in gw_rules if r.get("enabled", True))
    if not gw_rules:
        recs.append({"severity":"medium", "effort":"alto", "category":"Zero Trust", "zone":"Account",
            "title": "Sin reglas de Gateway configuradas",
            "detail": "No hay políticas de filtrado DNS/HTTP/Network. Los dispositivos WARP no tienen protección de contenido.",
            "mitigation": "Configurar reglas de Gateway en Zero Trust → Gateway → Firewall Policies: bloquear categorías maliciosas (malware, phishing, C2), restringir acceso a apps SaaS no autorizadas."})

    # Sin IdP
    if not idps:
        recs.append({"severity":"high", "effort":"alto", "category":"Zero Trust", "zone":"Account",
            "title": "Sin Identity Provider configurado",
            "detail": "No hay proveedores de identidad para autenticar usuarios en Access Applications.",
            "mitigation": "Configurar al menos un IdP (Azure AD, Okta, Google Workspace, GitHub) en Zero Trust → Settings → Authentication."})

    # Pocos devices WARP
    if devices.get("total", 0) == 0 and (apps or gw_rules):
        recs.append({"severity":"medium", "effort":"alto", "category":"Zero Trust", "zone":"Account",
            "title": "Sin dispositivos WARP registrados",
            "detail": "No hay dispositivos con el agente WARP instalado. Los usuarios no tienen protección de Gateway ni acceso privado vía WARP.",
            "mitigation": "Desplegar el cliente WARP en los dispositivos corporativos. Usar MDM para instalación masiva. Configurar device enrollment rules en Zero Trust → Devices."})

    # Asignar fase de roadmap según impacto (severidad) x esfuerzo
    for r in recs:
        phase_key = _roadmap_phase(r.get("severity", "info"), r.get("effort", "medio"))
        r["phase"] = phase_key
        r["phase_label"] = PHASES[phase_key]["label"]
        r["phase_window"] = PHASES[phase_key]["window"]

    # Sort by severity
    recs.sort(key=lambda r: SEVERITY_ORDER.get(r.get("severity","info"), 99))
    return recs


def _generate_recommendations_html(recs: list[dict]) -> str:
    """Genera el HTML de la sección de recomendaciones."""
    if not recs:
        return """
<section id="recommendations" class="mb-5">
  <div class="section-title">Recomendaciones y Mitigaciones</div>
  <div class="card"><div class="card-body text-center py-4">
    <span style="font-size:2rem">&#x2705;</span>
    <div class="mt-2 text-muted">No se encontraron hallazgos. La configuración cumple con las buenas prácticas.</div>
  </div></div>
</section>"""

    # Counters by severity
    by_sev = {}
    for r in recs:
        s = r.get("severity","info")
        by_sev[s] = by_sev.get(s, 0) + 1

    # Counter by category
    by_cat = {}
    for r in recs:
        c = r.get("category","Otro")
        by_cat[c] = by_cat.get(c, 0) + 1

    # KPI badges
    sev_badges = ""
    for sev in ["critical","high","medium","low","info"]:
        if sev in by_sev:
            sev_badges += (
                f'<span class="badge fs-6 me-2" '
                f'style="background:{SEVERITY_COLORS[sev]}">'
                f'{sev.upper()}: {by_sev[sev]}</span>'
            )

    # Rows grouped by category
    categories_order = ["SSL/TLS", "WAF", "Security", "Email Security", "DNS",
                        "Zero Trust", "Performance"]
    used_cats = sorted(by_cat.keys(), key=lambda c: categories_order.index(c) if c in categories_order else 99)

    rows_html = ""
    for cat in used_cats:
        cat_recs = [r for r in recs if r.get("category") == cat]
        rows_html += f'<tr class="table-dark"><td colspan="5" style="font-size:.88rem;font-weight:700">{cat} ({len(cat_recs)})</td></tr>'
        for r in cat_recs:
            sev = r.get("severity","info")
            rows_html += (
                f'<tr style="background:{SEVERITY_BG.get(sev,"")}">'
                f'<td><span class="badge" style="background:{SEVERITY_COLORS.get(sev,"#6c757d")}">'
                f'{sev.upper()}</span></td>'
                f'<td><strong>{r.get("title","")}</strong></td>'
                f'<td style="font-size:.78rem">{r.get("zone","")}</td>'
                f'<td style="font-size:.78rem">{r.get("detail","")}</td>'
                f'<td style="font-size:.78rem"><strong>{r.get("mitigation","")}</strong></td>'
                f'</tr>'
            )

    return f"""
<section id="recommendations" class="mb-5">
  <div class="section-title">Recomendaciones y Mitigaciones</div>

  <div class="d-flex gap-2 flex-wrap mb-3 align-items-center">
    <span style="font-weight:700;font-size:.9rem">{len(recs)} hallazgos:</span>
    {sev_badges}
  </div>

  <div class="card">
    <div class="card-body p-0">
      <div class="table-responsive">
        <table class="table table-sm mb-0" style="font-size:.82rem">
          <thead class="table-dark sticky-top">
            <tr>
              <th style="width:80px">Severidad</th>
              <th style="width:22%">Hallazgo</th>
              <th style="width:10%">Zona</th>
              <th style="width:28%">Detalle</th>
              <th style="width:30%">Mitigación</th>
            </tr>
          </thead>
          <tbody>
            {rows_html}
          </tbody>
        </table>
      </div>
    </div>
  </div>
</section>"""


EFFORT_LABELS = {"bajo": "Bajo", "medio": "Medio", "alto": "Alto"}
EFFORT_COLORS = {"bajo": "#28a745", "medio": "#fd7e14", "alto": "#dc3545"}

def _generate_roadmap_html(recs: list[dict]) -> str:
    """Genera el roadmap de implementación: hallazgos agrupados en 4 fases (kanban)."""
    if not recs:
        return ""

    by_phase = {k: [r for r in recs if r.get("phase") == k] for k in PHASE_ORDER}

    cols_html = ""
    for key in PHASE_ORDER:
        phase = PHASES[key]
        items = sorted(by_phase[key], key=lambda r: SEVERITY_ORDER.get(r.get("severity","info"), 99))
        cards = ""
        for r in items:
            sev = r.get("severity", "info")
            effort = r.get("effort", "medio")
            cards += (
                f'<div class="card mb-2" style="border-left:4px solid {SEVERITY_COLORS.get(sev,"#6c757d")}">'
                f'<div class="card-body p-2">'
                f'<div class="d-flex justify-content-between align-items-start mb-1">'
                f'<span class="badge" style="background:{SEVERITY_COLORS.get(sev,"#6c757d")};font-size:.68rem">{sev.upper()}</span>'
                f'<span class="badge" style="background:{EFFORT_COLORS.get(effort,"#6c757d")};font-size:.68rem">Esfuerzo: {EFFORT_LABELS.get(effort,effort)}</span>'
                f'</div>'
                f'<div style="font-size:.82rem;font-weight:700">{r.get("title","")}</div>'
                f'<div style="font-size:.72rem;color:#6c757d">{r.get("category","")} · {r.get("zone","")}</div>'
                f'</div></div>'
            )
        if not cards:
            cards = '<div class="text-muted text-center py-3" style="font-size:.8rem">Sin hallazgos en esta fase</div>'
        cols_html += f"""
    <div class="col-md-3">
      <div class="card h-100">
        <div class="card-header" style="border-top:4px solid {phase['color']}">
          <div style="font-weight:700">{phase['label']}</div>
          <div style="font-size:.72rem;color:#6c757d">{phase['window']} · {len(items)} hallazgo(s)</div>
        </div>
        <div class="card-body" style="max-height:520px;overflow-y:auto;background:#fafafa">
          {cards}
        </div>
        <div class="card-footer" style="font-size:.72rem;color:#6c757d;background:#fff">{phase['desc']}</div>
      </div>
    </div>"""

    return f"""
<section id="roadmap" class="mb-5">
  <div class="section-title">Roadmap de Recomendaciones</div>
  <p class="text-muted" style="font-size:.85rem;margin-top:-.5rem">
    Los {len(recs)} hallazgos organizados por impacto y esfuerzo, para planificar la remediación en el tiempo.
  </p>
  <div class="row g-3">
    {cols_html}
  </div>
</section>"""


def _generate_zt_html(zt: dict) -> str:
    """Genera el HTML de la sección Zero Trust."""
    apps       = zt.get("apps", [])
    groups     = zt.get("groups", [])
    idps       = zt.get("idps", [])
    tunnels    = zt.get("tunnels", [])
    gw_rules   = zt.get("gw_rules", [])
    gw_locs    = zt.get("gw_locations", [])
    devices    = zt.get("devices", {})

    has_data = any([apps, groups, idps, tunnels, gw_rules])
    if not has_data:
        return """
<section id="zerotrust" class="mb-5">
  <div class="section-title">Zero Trust / ZTNA</div>
  <div class="card"><div class="card-body text-muted text-center py-4">
    Sin datos de Zero Trust. Verificá que el token tenga permisos de Access: Read, Gateway: Read, Tunnel: Read.
  </div></div>
</section>"""

    # --- KPIs ---
    total_apps     = len(apps)
    total_tunnels  = len(tunnels)
    active_tunnels = sum(1 for t in tunnels if t.get("status") == "healthy")
    total_gw_rules = len(gw_rules)
    active_gw      = sum(1 for r in gw_rules if r.get("enabled", True))
    total_devices  = devices.get("total", 0)
    total_idps     = len(idps)

    # --- Access Apps table ---
    apps_rows = ""
    for app in apps:
        pol_badges = ""
        for p in app.get("policies", []):
            dec_color = {"allow":"success","deny":"danger","bypass":"warning",
                         "non_identity":"info"}.get(p.get("decision",""), "secondary")
            rules_summary = ", ".join(p.get("include",[])[:3]) or "—"
            pol_badges += (
                f'<div class="mb-1">'
                f'<span class="badge bg-{dec_color} me-1">{p.get("decision","").upper()}</span>'
                f'<strong>{p.get("name","")}</strong>'
                f'<small class="text-muted ms-1">({rules_summary})</small>'
                f'</div>'
            )
        if not pol_badges:
            pol_badges = '<span class="text-muted">Sin políticas</span>'

        app_type_badge = {"self_hosted":"primary","saas":"info","bookmark":"secondary",
                          "ssh":"dark","vnc":"dark","app_launcher":"warning",
                          "warp":"success"}.get(app.get("type",""), "secondary")
        apps_rows += (
            f'<tr>'
            f'<td><strong>{app.get("name","")}</strong></td>'
            f'<td><span class="badge bg-{app_type_badge}">{app.get("type","")}</span></td>'
            f'<td><code style="font-size:.75rem">{app.get("domain","") or "—"}</code></td>'
            f'<td>{app.get("session_duration","") or "—"}</td>'
            f'<td>{app.get("policies_count",0)}</td>'
            f'<td style="font-size:.78rem">{pol_badges}</td>'
            f'</tr>'
        )

    # --- Tunnels table ---
    tunnels_rows = ""
    for t in tunnels:
        st_color = {"healthy":"success","down":"danger","inactive":"secondary",
                     "degraded":"warning"}.get(t.get("status",""), "secondary")
        conns = ""
        for c in t.get("conn_details", []):
            conns += f'<span class="badge bg-secondary me-1">{c.get("colo","")}</span>'
        tunnels_rows += (
            f'<tr>'
            f'<td><strong>{t.get("name","")}</strong></td>'
            f'<td><span class="badge bg-{st_color}">{t.get("status","")}</span></td>'
            f'<td>{t.get("connections",0)}</td>'
            f'<td>{conns or "—"}</td>'
            f'<td>{t.get("created","")}</td>'
            f'</tr>'
        )

    # --- Gateway rules table ---
    gw_rows = ""
    for r in gw_rules:
        en = r.get("enabled", True)
        traffic = r.get("traffic","")
        traffic_badge = {"http":"primary","dns":"info","l4":"dark"}.get(traffic, "secondary")
        gw_rows += (
            f'<tr class="{"" if en else "table-secondary"}">'
            f'<td><span class="badge bg-{"success" if en else "secondary"}">{"ON" if en else "OFF"}</span></td>'
            f'<td><strong>{r.get("name","")}</strong></td>'
            f'<td><span class="badge bg-{traffic_badge}">{traffic or "—"}</span></td>'
            f'<td><code>{r.get("action","")}</code></td>'
            f'<td style="font-size:.75rem">{r.get("description","")[:60] or "—"}</td>'
            f'</tr>'
        )

    # --- IdPs table ---
    idps_rows = ""
    for idp in idps:
        idps_rows += (
            f'<tr><td><strong>{idp.get("name","")}</strong></td>'
            f'<td><span class="badge bg-info">{idp.get("type","")}</span></td></tr>'
        )

    # --- Devices summary ---
    dev_platform_badges = "".join(
        f'<span class="badge bg-secondary me-1">{p}: {c}</span>'
        for p, c in devices.get("by_platform", {}).items()
    )

    return f"""
<section id="zerotrust" class="mb-5">
  <div class="section-title">Zero Trust / ZTNA</div>

  <!-- ZT KPIs -->
  <div class="row g-3 mb-4">
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid #6610f2">
        <div class="card-body">
          <div class="kpi-number">{total_apps}</div>
          <div class="kpi-label">Access Apps</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid {'#28a745' if active_tunnels == total_tunnels and total_tunnels > 0 else '#dc3545' if total_tunnels > 0 else '#6c757d'}">
        <div class="card-body">
          <div class="kpi-number">{active_tunnels}/{total_tunnels}</div>
          <div class="kpi-label">Tunnels Healthy</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid #0d6efd">
        <div class="card-body">
          <div class="kpi-number">{active_gw}/{total_gw_rules}</div>
          <div class="kpi-label">Gateway Rules</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid var(--cf-orange)">
        <div class="card-body">
          <div class="kpi-number">{total_devices}</div>
          <div class="kpi-label">WARP Devices</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid #0dcaf0">
        <div class="card-body">
          <div class="kpi-number">{total_idps}</div>
          <div class="kpi-label">Identity Providers</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid #6c757d">
        <div class="card-body">
          <div class="kpi-number">{len(groups)}</div>
          <div class="kpi-label">Access Groups</div>
        </div>
      </div>
    </div>
  </div>

  <!-- ZT Tabs -->
  <div class="card">
    <div class="card-body p-0">
      <ul class="nav nav-tabs px-3 pt-2" id="ztTabs">
        <li class="nav-item"><button class="nav-link active" data-bs-toggle="tab" data-bs-target="#zt_apps">Access Apps ({total_apps})</button></li>
        <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#zt_tunnels">Tunnels ({total_tunnels})</button></li>
        <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#zt_gateway">Gateway ({total_gw_rules})</button></li>
        <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#zt_idps">IdPs ({total_idps})</button></li>
        <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#zt_devices">Devices ({total_devices})</button></li>
      </ul>
      <div class="tab-content p-3">
        <!-- ACCESS APPS -->
        <div class="tab-pane fade show active" id="zt_apps">
          <div class="table-responsive" style="max-height:500px;overflow-y:auto">
            <table class="table table-sm table-hover mb-0" style="font-size:.82rem">
              <thead class="table-dark sticky-top">
                <tr><th>Aplicación</th><th>Tipo</th><th>Dominio</th><th>Sesión</th><th>#Pol</th><th>Políticas de acceso</th></tr>
              </thead>
              <tbody>{apps_rows or '<tr><td colspan="6" class="text-muted text-center">Sin aplicaciones configuradas</td></tr>'}</tbody>
            </table>
          </div>
        </div>
        <!-- TUNNELS -->
        <div class="tab-pane fade" id="zt_tunnels">
          <div class="table-responsive" style="max-height:400px;overflow-y:auto">
            <table class="table table-sm table-hover mb-0" style="font-size:.82rem">
              <thead class="table-dark sticky-top">
                <tr><th>Tunnel</th><th>Estado</th><th>Conexiones</th><th>PoPs</th><th>Creado</th></tr>
              </thead>
              <tbody>{tunnels_rows or '<tr><td colspan="5" class="text-muted text-center">Sin tunnels configurados</td></tr>'}</tbody>
            </table>
          </div>
        </div>
        <!-- GATEWAY -->
        <div class="tab-pane fade" id="zt_gateway">
          <div class="mb-2 d-flex gap-2 flex-wrap">
            {"".join(f'<span class="badge bg-secondary">{l.get("name","")}</span>' for l in gw_locs) or '<span class="text-muted">Sin locations</span>'}
          </div>
          <div class="table-responsive" style="max-height:400px;overflow-y:auto">
            <table class="table table-sm table-hover mb-0" style="font-size:.82rem">
              <thead class="table-dark sticky-top">
                <tr><th>Estado</th><th>Regla</th><th>Tráfico</th><th>Acción</th><th>Descripción</th></tr>
              </thead>
              <tbody>{gw_rows or '<tr><td colspan="5" class="text-muted text-center">Sin reglas de Gateway</td></tr>'}</tbody>
            </table>
          </div>
        </div>
        <!-- IdPs -->
        <div class="tab-pane fade" id="zt_idps">
          <div class="table-responsive">
            <table class="table table-sm table-hover mb-0" style="font-size:.82rem">
              <thead class="table-dark">
                <tr><th>Proveedor</th><th>Tipo</th></tr>
              </thead>
              <tbody>{idps_rows or '<tr><td colspan="2" class="text-muted text-center">Sin IdPs configurados</td></tr>'}</tbody>
            </table>
          </div>
        </div>
        <!-- DEVICES -->
        <div class="tab-pane fade" id="zt_devices">
          <div class="row g-3">
            <div class="col-md-6">
              <div class="card">
                <div class="card-header" style="font-size:.85rem">Dispositivos WARP</div>
                <div class="card-body">
                  <div class="mb-2">
                    <strong style="font-size:1.3rem">{total_devices}</strong>
                    <span class="text-muted ms-1">dispositivos registrados</span>
                  </div>
                  <div class="mb-2">Por plataforma: {dev_platform_badges or '<span class="text-muted">—</span>'}</div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</section>"""


# ---------------------------
# HTML Report
# ---------------------------
def generate_html_report(
    accounts: list[dict],
    zones_data: list[dict],
    members_by_account: dict,
    client_name: str,
    zt_data: dict = None,
) -> str:
    report_date = datetime.now().strftime("%Y-%m-%d %H:%M")
    title       = f"Cloudflare Health Check — {client_name or 'Reporte'}"
    _recs       = generate_recommendations(zones_data, zt_data or _empty_zt())

    # Account summary
    account_rows = []
    for acc in accounts:
        mid = acc.get("id","")
        members = members_by_account.get(mid, [])
        account_rows.append({
            "id":      mid,
            "name":    acc.get("name",""),
            "type":    acc.get("type",""),
            "members": len(members),
        })

    total_zones   = len(zones_data)
    active_zones  = sum(1 for z in zones_data if z["status"] == "active")
    avg_score     = round(sum(z["score"]["score"] for z in zones_data) / total_zones) if total_zones else 0
    total_threats = sum(z["analytics"].get("threats_total",0) for z in zones_data)
    total_req     = sum(z["analytics"].get("requests_total",0) for z in zones_data)

    # Zone summary cards data
    zones_summary = []
    for z in zones_data:
        sc = z["score"]
        zones_summary.append({
            "id":     z["id"],
            "name":   z["name"],
            "plan":   z["plan"],
            "status": z["status"],
            "score":  sc["score"],
            "good":   sc["good"],
            "warn":   sc["warn"],
            "bad":    sc["bad"],
            "requests_7d": z["analytics"].get("requests_total",0),
            "threats_7d":  z["analytics"].get("threats_total",0),
            "bandwidth_7d":_bytes_human(z["analytics"].get("bandwidth_total",0)),
        })

    # Per-zone HTML sections
    zone_sections_html = ""
    for z in zones_data:
        sc     = z["score"]
        color  = _score_color(sc["score"])
        sec_id = f"zone_{z['id'][:8]}"

        # DNS records table
        dns_rows = "".join(
            f'<tr><td><code>{r.get("type","")}</code></td>'
            f'<td>{r.get("name","")}</td>'
            f'<td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'
            f'<small>{r.get("content","")[:80]}</small></td>'
            f'<td>{"🟠 Proxy" if r.get("proxied") else "⚪ DNS only"}</td></tr>'
            for r in z["dns_records"][:50]
        )

        # WAF L7 — Security Rules (como el dashboard de Cloudflare)
        waf = z.get("waf_l7", {})

        def _waf_rule_table(rules, show_expression=True):
            if not rules:
                return '<div class="text-muted text-center py-2" style="font-size:.82rem">Sin reglas configuradas</div>'
            rows = ""
            for r in rules:
                en = r.get("enabled", True)
                expr = r.get("expression","") or ""
                rows += (
                    f'<tr class="{"" if en else "table-secondary"}">'
                    f'<td><span class="badge bg-{"success" if en else "secondary"}">'
                    f'{"ON" if en else "OFF"}</span></td>'
                    f'<td>{r.get("description","") or "—"}</td>'
                    f'<td><code>{r.get("action","")}</code></td>'
                    + (f'<td style="font-size:.72rem;max-width:280px;overflow:hidden;white-space:nowrap">'
                       f'{expr[:90]}</td>' if show_expression else '')
                    + '</tr>'
                )
            cols = '<th style="width:50px">Estado</th><th>Descripción</th><th>Acción</th>' + ('<th>Expresión</th>' if show_expression else '')
            return (
                f'<div class="table-responsive" style="max-height:280px;overflow-y:auto">'
                f'<table class="table table-sm table-hover mb-0" style="font-size:.78rem">'
                f'<thead class="table-dark sticky-top"><tr>{cols}</tr></thead>'
                f'<tbody>{rows}</tbody></table></div>'
            )

        # Custom Rules
        custom_count = len(waf.get("custom_rules",[]))
        custom_active = sum(1 for r in waf.get("custom_rules",[]) if r.get("enabled",True))

        # Rate Limiting
        rl_count = len(waf.get("rate_limiting",[]))
        rl_active = sum(1 for r in waf.get("rate_limiting",[]) if r.get("enabled",True))

        # Managed Rules
        managed_count = len(waf.get("managed_rules",[]))
        managed_active = sum(1 for r in waf.get("managed_rules",[]) if r.get("enabled",True))

        # Managed rules — tabla especial (no mostrar expresiones, mostrar overrides)
        managed_rows_html = ""
        if waf.get("managed_rules"):
            for r in waf["managed_rules"]:
                en = r.get("enabled", True)
                overrides_badge = f' <span class="badge bg-info">{r["overrides"]} overrides</span>' if r.get("overrides") else ""
                managed_rows_html += (
                    f'<tr class="{"" if en else "table-secondary"}">'
                    f'<td><span class="badge bg-{"success" if en else "secondary"}">'
                    f'{"ON" if en else "OFF"}</span></td>'
                    f'<td>{r.get("description","") or "Managed Ruleset"}{overrides_badge}</td>'
                    f'<td><code>{r.get("action","execute")}</code></td>'
                    f'</tr>'
                )
            managed_table = (
                '<div class="table-responsive"><table class="table table-sm table-hover mb-0" style="font-size:.78rem">'
                '<thead class="table-dark"><tr><th style="width:50px">Estado</th><th>Ruleset</th><th>Acción</th></tr></thead>'
                f'<tbody>{managed_rows_html}</tbody></table></div>'
            )
        else:
            managed_table = '<div class="text-muted text-center py-2" style="font-size:.82rem">Sin managed rules configuradas</div>'

        # IP Access Rules
        ip_rules = waf.get("ip_access_rules",[])
        ip_count = len(ip_rules)
        ip_rows_html = ""
        for r in ip_rules:
            mode_color = {"block":"danger","challenge":"warning","whitelist":"success",
                          "js_challenge":"warning"}.get(r.get("mode",""), "secondary")
            ip_rows_html += (
                f'<tr>'
                f'<td><span class="badge bg-{mode_color}">{r.get("mode","").upper()}</span></td>'
                f'<td><code>{r.get("target","")}</code></td>'
                f'<td><code>{r.get("value","")}</code></td>'
                f'<td style="font-size:.75rem">{r.get("notes","") or "—"}</td>'
                f'<td>{r.get("created_on","")}</td>'
                f'</tr>'
            )
        ip_table = (
            '<div class="table-responsive"><table class="table table-sm table-hover mb-0" style="font-size:.78rem">'
            '<thead class="table-dark"><tr><th>Modo</th><th>Target</th><th>Valor</th><th>Notas</th><th>Creado</th></tr></thead>'
            f'<tbody>{ip_rows_html}</tbody></table></div>'
        ) if ip_rows_html else '<div class="text-muted text-center py-2" style="font-size:.82rem">Sin IP access rules</div>'

        # DDoS
        ddos = waf.get("ddos_config",[])
        ddos_info = ""
        if ddos:
            d = ddos[0]
            ddos_info = (
                f'<span class="badge bg-{"success" if d.get("enabled") else "secondary"} me-1">'
                f'{"Activo" if d.get("enabled") else "Inactivo"}</span>'
                f'{d.get("active_rules",0)}/{d.get("total_rules",0)} reglas activas'
            )
        else:
            ddos_info = '<span class="text-muted">Protección por defecto de Cloudflare</span>'

        waf_tab_html = f"""
          <!-- WAF Summary badges -->
          <div class="d-flex gap-2 flex-wrap mb-3">
            <span class="badge bg-{'success' if custom_active else 'secondary'} fs-6">Custom Rules: {custom_active}/{custom_count}</span>
            <span class="badge bg-{'success' if rl_active else 'secondary'} fs-6">Rate Limiting: {rl_active}/{rl_count}</span>
            <span class="badge bg-{'success' if managed_active else 'secondary'} fs-6">Managed Rules: {managed_active}/{managed_count}</span>
            <span class="badge bg-{'success' if ip_count else 'secondary'} fs-6">IP Access: {ip_count}</span>
            <span class="badge bg-info fs-6">DDoS L7: {ddos_info}</span>
          </div>

          <!-- Custom Rules -->
          <div class="mb-3">
            <div class="d-flex justify-content-between align-items-center mb-1">
              <strong style="font-size:.88rem">Custom Rules</strong>
              <span class="text-muted" style="font-size:.78rem">{custom_active} activas / {custom_count} total</span>
            </div>
            {_waf_rule_table(waf.get("custom_rules",[]))}
          </div>

          <!-- Rate Limiting -->
          <div class="mb-3">
            <div class="d-flex justify-content-between align-items-center mb-1">
              <strong style="font-size:.88rem">Rate Limiting Rules</strong>
              <span class="text-muted" style="font-size:.78rem">{rl_active} activas / {rl_count} total</span>
            </div>
            {_waf_rule_table(waf.get("rate_limiting",[]))}
          </div>

          <!-- Managed Rules -->
          <div class="mb-3">
            <div class="d-flex justify-content-between align-items-center mb-1">
              <strong style="font-size:.88rem">Managed Rules</strong>
              <span class="text-muted" style="font-size:.78rem">{managed_active} activas / {managed_count} total</span>
            </div>
            {managed_table}
          </div>

          <!-- IP Access Rules -->
          <div class="mb-3">
            <div class="d-flex justify-content-between align-items-center mb-1">
              <strong style="font-size:.88rem">IP Access Rules</strong>
              <span class="text-muted" style="font-size:.78rem">{ip_count} reglas</span>
            </div>
            {ip_table}
          </div>
        """

        # SSL cert info
        cert_info = ""
        for cert in z["ssl_certs"][:2]:
            cert_info += (
                f'<span class="badge bg-{"success" if cert.get("status")=="active" else "secondary"} me-1">'
                f'{cert.get("type","?")} — {cert.get("status","?")}</span>'
            )

        zone_sections_html += f"""
<div class="card mb-4" id="{sec_id}">
  <div class="card-header d-flex justify-content-between align-items-center flex-wrap gap-2"
       style="cursor:pointer" data-bs-toggle="collapse" data-bs-target="#body_{sec_id}">
    <div class="d-flex align-items-center gap-3">
      <div style="width:48px;height:48px;border-radius:50%;background:{color};
                  display:flex;align-items:center;justify-content:center;
                  color:#fff;font-weight:700;font-size:1rem">{sc['score']}</div>
      <div>
        <strong style="font-size:1rem">{z['name']}</strong>
        <div style="font-size:.78rem;color:#6c757d">{z['plan']} &nbsp;|&nbsp;
          <span class="text-{'success' if z['status']=='active' else 'secondary'}">{z['status']}</span>
        </div>
      </div>
    </div>
    <div class="d-flex gap-3 text-center" style="font-size:.8rem">
      <div><div style="color:#28a745;font-weight:700">{sc['good']}</div><div class="text-muted">OK</div></div>
      <div><div style="color:#ffc107;font-weight:700">{sc['warn']}</div><div class="text-muted">Warn</div></div>
      <div><div style="color:#dc3545;font-weight:700">{sc['bad']}</div><div class="text-muted">Risk</div></div>
      <div><div style="font-weight:700">{z['analytics'].get('requests_total',0):,}</div><div class="text-muted">Req 7d</div></div>
      <div><div style="color:#dc3545;font-weight:700">{z['analytics'].get('threats_total',0):,}</div><div class="text-muted">Threats 7d</div></div>
    </div>
    <span style="font-size:.8rem;color:#6c757d">▼</span>
  </div>
  <div class="collapse show" id="body_{sec_id}">
    <div class="card-body p-0">
      <ul class="nav nav-tabs px-3 pt-2" id="tabs_{sec_id}">
        <li class="nav-item"><button class="nav-link active" data-bs-toggle="tab" data-bs-target="#sec_{sec_id}_security">Seguridad</button></li>
        <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#sec_{sec_id}_perf">Performance</button></li>
        <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#sec_{sec_id}_dns">DNS</button></li>
        <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#sec_{sec_id}_fw">WAF / Security</button></li>
        <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#sec_{sec_id}_analytics">Analytics</button></li>
      </ul>
      <div class="tab-content p-3">
        <!-- SECURITY -->
        <div class="tab-pane fade show active" id="sec_{sec_id}_security">
          <div class="row g-3">
            <div class="col-md-8">
              {_eval_table_html(z['evaluations'], 'security')}
            </div>
            <div class="col-md-4">
              <div class="card">
                <div class="card-header" style="font-size:.85rem">SSL / Certificados</div>
                <div class="card-body py-2">
                  <div class="mb-2">{cert_info or '<span class="text-muted">Sin info</span>'}</div>
                  <small class="text-muted">Modo SSL: <strong>{z['settings'].get('ssl','—')}</strong></small><br>
                  <small class="text-muted">TLS mínimo: <strong>{z['settings'].get('min_tls_version','—')}</strong></small>
                </div>
              </div>
              <div class="card mt-2">
                <div class="card-header" style="font-size:.85rem">Email Auth (DNS)</div>
                <div class="card-body py-2" style="font-size:.82rem">
                  <div>SPF: {'<span class="text-success">✓</span>' if z['spf'] else '<span class="text-danger">✗ No encontrado</span>'}</div>
                  <div>DMARC: {'<span class="text-success">✓</span>' if z['dmarc'] else '<span class="text-danger">✗ No encontrado</span>'}</div>
                  <div>DKIM: {'<span class="text-success">✓</span>' if z['dkim'] else '<span class="text-warning">⚠ No encontrado</span>'}</div>
                </div>
              </div>
            </div>
          </div>
        </div>
        <!-- PERFORMANCE -->
        <div class="tab-pane fade" id="sec_{sec_id}_perf">
          {_eval_table_html(z['evaluations'], 'performance')}
        </div>
        <!-- DNS -->
        <div class="tab-pane fade" id="sec_{sec_id}_dns">
          <div class="mb-2 d-flex gap-2 flex-wrap">
            {"".join(f'<span class="badge bg-secondary">{t}: {c}</span>' for t,c in z["dns_by_type"].items())}
            <span class="badge {'bg-success' if z['dnssec'].get('status')=='active' else 'bg-danger'}">
              DNSSEC: {z['dnssec'].get('status','?')}</span>
          </div>
          <div class="table-responsive" style="max-height:380px;overflow-y:auto">
            <table class="table table-sm table-hover mb-0" style="font-size:.8rem">
              <thead class="table-dark sticky-top">
                <tr><th>Tipo</th><th>Nombre</th><th>Contenido</th><th>Proxy</th></tr>
              </thead>
              <tbody>{dns_rows}</tbody>
            </table>
          </div>
        </div>
        <!-- WAF / SECURITY RULES -->
        <div class="tab-pane fade" id="sec_{sec_id}_fw">
          {waf_tab_html}
        </div>
        <!-- ANALYTICS -->
        <div class="tab-pane fade" id="sec_{sec_id}_analytics">
          <div class="row g-3 mb-3">
            <div class="col-6 col-md-3"><div class="card text-center py-2">
              <div style="font-size:1.4rem;font-weight:700">{z['analytics'].get('requests_total',0):,}</div>
              <div class="text-muted" style="font-size:.78rem">Requests totales (7d)</div>
            </div></div>
            <div class="col-6 col-md-3"><div class="card text-center py-2">
              <div style="font-size:1.4rem;font-weight:700;color:#28a745">
                {round(z['analytics'].get('requests_cached',0)/max(z['analytics'].get('requests_total',1),1)*100)}%
              </div>
              <div class="text-muted" style="font-size:.78rem">Cache Hit Rate</div>
            </div></div>
            <div class="col-6 col-md-3"><div class="card text-center py-2">
              <div style="font-size:1.4rem;font-weight:700;color:#dc3545">{z['analytics'].get('threats_total',0):,}</div>
              <div class="text-muted" style="font-size:.78rem">Amenazas bloqueadas (7d)</div>
            </div></div>
            <div class="col-6 col-md-3"><div class="card text-center py-2">
              <div style="font-size:1.4rem;font-weight:700">{_bytes_human(z['analytics'].get('bandwidth_total',0))}</div>
              <div class="text-muted" style="font-size:.78rem">Bandwidth total (7d)</div>
            </div></div>
          </div>
          <div class="chart-container-trend">
            <canvas id="chart_trend_{sec_id}"></canvas>
          </div>
        </div>
      </div>
    </div>
  </div>
</div>"""

    # Score distribution data for overview chart
    score_bins = {"80-100": 0, "60-79": 0, "0-59": 0}
    for z in zones_data:
        s = z["score"]["score"]
        if s >= 80: score_bins["80-100"] += 1
        elif s >= 60: score_bins["60-79"] += 1
        else: score_bins["0-59"] += 1

    # Analytics aggregated trend
    all_dates = sorted(set(d for z in zones_data for d in z["trend_dates"]))
    trend_agg_req = {}
    trend_agg_thr = {}
    for z in zones_data:
        for d, req, thr in zip(z["trend_dates"], z["trend_requests"], z["trend_threats"]):
            trend_agg_req[d] = trend_agg_req.get(d,0) + req
            trend_agg_thr[d] = trend_agg_thr.get(d,0) + thr
    agg_dates = sorted(trend_agg_req.keys())
    agg_req   = [trend_agg_req[d] for d in agg_dates]
    agg_thr   = [trend_agg_thr[d] for d in agg_dates]

    # Per-zone trend JS
    zone_trend_js = ""
    for z in zones_data:
        sec_id = f"zone_{z['id'][:8]}"
        if not z["trend_dates"]:
            continue
        zone_trend_js += f"""
new Chart(document.getElementById('chart_trend_{sec_id}'), {{
  type: 'bar',
  data: {{
    labels: {json.dumps(z['trend_dates'])},
    datasets: [
      {{ label:'Requests', data:{json.dumps(z['trend_requests'])}, backgroundColor:'rgba(13,110,253,.6)', yAxisID:'yR', borderRadius:2 }},
      {{ label:'Threats',  data:{json.dumps(z['trend_threats'])},  backgroundColor:'rgba(220,53,69,.7)',  type:'line', yAxisID:'yT', tension:.3, pointRadius:2 }}
    ]
  }},
  options: {{ responsive:true, maintainAspectRatio:false,
    plugins:{{ legend:{{ position:'bottom', labels:{{ boxWidth:10 }} }} }},
    scales:{{
      yR:{{ type:'linear', position:'left',  beginAtZero:true, grid:{{ display:false }} }},
      yT:{{ type:'linear', position:'right', beginAtZero:true, grid:{{ drawOnChartArea:false }} }},
      x:{{ grid:{{ display:false }}, ticks:{{ maxTicksLimit:10 }} }}
    }}
  }}
}});"""

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{title}</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js"></script>
  <style>
    :root {{ --cf-orange: #F48120; --cf-dark: #1a1a1a; }}
    body {{ background:#f5f5f7; font-family:'Segoe UI',system-ui,sans-serif; }}
    .navbar {{ background:var(--cf-dark) !important; border-bottom:3px solid var(--cf-orange); }}
    .navbar-brand {{ color:#fff !important; font-weight:700; }}
    /* — Navbar links — */
    .navbar .nav-link {{ color:rgba(255,255,255,.75) !important; font-size:.85rem; }}
    .navbar .nav-link:hover {{ color:#fff !important; }}

    /* — Zone tabs (Seguridad, Performance, DNS, WAF, Analytics) — */
    .nav-tabs {{
      background: #f0f0f2;
      border-bottom: 2px solid #dee2e6;
      padding-top: .4rem !important;
      padding-bottom: 0 !important;
    }}
    .nav-tabs .nav-link {{
      color: #555 !important;
      font-size: .82rem;
      font-weight: 500;
      border: none !important;
      border-radius: 6px 6px 0 0 !important;
      padding: .5rem 1rem;
      margin-bottom: -2px;
      transition: all .15s;
    }}
    .nav-tabs .nav-link:hover {{
      color: var(--cf-orange) !important;
      background: rgba(244,129,32,.08);
    }}
    .nav-tabs .nav-link.active {{
      color: var(--cf-orange) !important;
      font-weight: 700;
      background: #fff !important;
      border: 2px solid #dee2e6 !important;
      border-bottom-color: #fff !important;
    }}

    /* — Section titles — */
    .section-title {{
      font-size:1.05rem; font-weight:700; text-transform:uppercase;
      letter-spacing:.5px; color:var(--cf-orange); border-left:4px solid var(--cf-orange);
      padding-left:.6rem; margin-bottom:1rem;
    }}

    /* — Cards — */
    .card {{
      border:none; border-radius:10px;
      box-shadow:0 2px 8px rgba(0,0,0,.07);
      background:#fff;
    }}
    .card-header {{
      background:#fafafa; border-bottom:1px solid #e9ecef;
      font-weight:600; font-size:.9rem;
    }}

    /* — KPI cards — */
    .kpi-card {{ border-radius:10px; box-shadow:0 2px 8px rgba(0,0,0,.08); }}
    .kpi-number {{ font-size:2rem; font-weight:700; line-height:1; }}
    .kpi-label {{
      font-size:.78rem; text-transform:uppercase; letter-spacing:.4px;
      color:#6c757d; margin-top:.2rem;
    }}

    /* — Tab content area — */
    .tab-content {{
      background:#fff;
      border-left: 1px solid #dee2e6;
      border-right: 1px solid #dee2e6;
      border-bottom: 1px solid #dee2e6;
      border-radius: 0 0 8px 8px;
    }}

    /* — Evaluation table rows — */
    .eval-good {{ background:rgba(40,167,69,.06); }}
    .eval-warn {{ background:rgba(255,193,7,.10); }}
    .eval-bad  {{ background:rgba(220,53,69,.07); }}

    .chart-container-trend {{ position:relative; height:200px; }}

    footer {{
      background:var(--cf-dark); color:rgba(255,255,255,.4);
      font-size:.78rem; padding:1rem 2rem; margin-top:3rem;
    }}

    /* — Scrollbar styling — */
    .table-responsive::-webkit-scrollbar {{ width:6px; }}
    .table-responsive::-webkit-scrollbar-thumb {{ background:#ccc; border-radius:3px; }}

    @media print {{
      .no-print {{ display:none !important; }}
      .card {{ break-inside:avoid; }}
    }}
  </style>
</head>
<body>

<nav class="navbar navbar-dark sticky-top no-print">
  <div class="container-fluid">
    <span class="navbar-brand">
      <svg width="20" height="14" viewBox="0 0 120 80" fill="var(--cf-orange)" style="margin-right:6px">
        <ellipse cx="60" cy="40" rx="58" ry="30"/><ellipse cx="60" cy="40" rx="42" ry="20" fill="#1a1a1a"/>
        <ellipse cx="60" cy="40" rx="26" ry="12"/>
      </svg>
      Cloudflare Health Check
    </span>
    <div class="d-flex gap-3 align-items-center">
      <a class="nav-link" href="#summary">Resumen</a>
      <a class="nav-link" href="#recommendations">Recomendaciones</a>
      <a class="nav-link" href="#roadmap">Roadmap</a>
      <a class="nav-link" href="#zones">Zonas</a>
      <a class="nav-link" href="#zerotrust">Zero Trust</a>
      <a class="nav-link" href="#analytics">Analytics</a>
      <button class="btn btn-sm btn-outline-light ms-2" onclick="window.print()">⎙ PDF</button>
    </div>
  </div>
</nav>

<div style="background:var(--cf-dark);color:#fff;padding:1.5rem 2rem 1.2rem">
  <div class="d-flex justify-content-between align-items-end flex-wrap gap-2">
    <div>
      <div style="font-size:1.4rem;font-weight:700">{client_name or 'Cloudflare Health Check'}</div>
      <div style="color:rgba(255,255,255,.5);font-size:.85rem">Generado: {report_date}</div>
    </div>
    <div style="text-align:right;font-size:.78rem;color:rgba(255,255,255,.35)">
      Datos: últimos 7 días (analytics) / snapshot actual (config)
    </div>
  </div>
</div>

<div class="container-fluid px-4 py-4">

<!-- SECTION 1: SUMMARY -->
<section id="summary" class="mb-5">
  <div class="section-title">Resumen Ejecutivo</div>
  <div class="row g-3 mb-4">
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid var(--cf-orange)">
        <div class="card-body">
          <div class="kpi-number">{total_zones}</div>
          <div class="kpi-label">Zonas totales</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid #28a745">
        <div class="card-body">
          <div class="kpi-number">{active_zones}</div>
          <div class="kpi-label">Zonas activas</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid {_score_color(avg_score)}">
        <div class="card-body">
          <div class="kpi-number">{avg_score}</div>
          <div class="kpi-label">Score promedio</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid #0d6efd">
        <div class="card-body">
          <div class="kpi-number">{total_req:,}</div>
          <div class="kpi-label">Requests (7d)</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid #dc3545">
        <div class="card-body">
          <div class="kpi-number">{total_threats:,}</div>
          <div class="kpi-label">Amenazas (7d)</div>
        </div>
      </div>
    </div>
    <div class="col-6 col-md-2">
      <div class="card kpi-card h-100" style="border-top:4px solid #6c757d">
        <div class="card-body">
          <div class="kpi-number">{sum(len(z['fw_rules']) for z in zones_data)}</div>
          <div class="kpi-label">Reglas firewall</div>
        </div>
      </div>
    </div>
  </div>

  <!-- Score distribution + Trend -->
  <div class="row g-3">
    <div class="col-md-3">
      <div class="card h-100">
        <div class="card-header">Score por zona</div>
        <div class="card-body d-flex align-items-center justify-content-center">
          <div style="width:220px;height:220px;position:relative">
            <canvas id="chartScoreDist"></canvas>
          </div>
        </div>
      </div>
    </div>
    <div class="col-md-5">
      <div class="card h-100">
        <div class="card-header">Requests + Amenazas (7d — todas las zonas)</div>
        <div class="card-body">
          <div class="chart-container-trend">
            <canvas id="chartAggTrend"></canvas>
          </div>
        </div>
      </div>
    </div>
    <div class="col-md-4">
      <div class="card h-100">
        <div class="card-header">Zonas — resumen</div>
        <div class="card-body p-0">
          <div class="table-responsive" style="max-height:240px;overflow-y:auto">
            <table class="table table-sm table-hover mb-0">
              <thead class="table-dark sticky-top">
                <tr><th>Zona</th><th>Score</th><th>Plan</th><th>Threats 7d</th></tr>
              </thead>
              <tbody>
                {"".join(f'<tr><td><a href="#zone_{z["id"][:8]}">{z["name"]}</a></td>'
                          f'<td><strong style="color:{_score_color(z["score"])}">{z["score"]}</strong></td>'
                          f'<td><small>{z["plan"]}</small></td>'
                          f'<td style="color:#dc3545">{z["threats_7d"]:,}</td></tr>'
                          for z in zones_summary)}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  </div>
</section>

<!-- SECTION 1.5: RECOMMENDATIONS -->
{_generate_recommendations_html(_recs)}

<!-- SECTION 1.6: ROADMAP -->
{_generate_roadmap_html(_recs)}

<!-- SECTION 2: ZONES -->
<section id="zones" class="mb-5">
  <div class="section-title">Health Check por Zona</div>
  {zone_sections_html}
</section>

<!-- SECTION 3: ZERO TRUST -->
{_generate_zt_html(zt_data or _empty_zt())}

<!-- SECTION 4: ANALYTICS -->
<section id="analytics" class="mb-5">
  <div class="section-title">Analytics comparativo (7 días)</div>
  <div class="row g-3">
    <div class="col-md-6">
      <div class="card">
        <div class="card-header">Requests por zona</div>
        <div class="card-body">
          <div style="position:relative;height:280px">
            <canvas id="chartZoneReq"></canvas>
          </div>
        </div>
      </div>
    </div>
    <div class="col-md-6">
      <div class="card">
        <div class="card-header">Amenazas bloqueadas por zona</div>
        <div class="card-body">
          <div style="position:relative;height:280px">
            <canvas id="chartZoneThr"></canvas>
          </div>
        </div>
      </div>
    </div>
  </div>
</section>

</div>

<footer class="no-print">
  <div class="d-flex justify-content-between flex-wrap gap-2">
    <span>Cloudflare Health Check &mdash; {client_name}</span>
    <span>Generado: {report_date}</span>
  </div>
</footer>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script>
Chart.defaults.font.family = "'Segoe UI', system-ui, sans-serif";

// Score distribution donut
new Chart(document.getElementById('chartScoreDist'), {{
  type:'doughnut',
  data:{{ labels:['≥80 (Bueno)','60-79 (Regular)','<60 (Riesgo)'],
          datasets:[{{ data:[{score_bins['80-100']},{score_bins['60-79']},{score_bins['0-59']}],
                       backgroundColor:['#28a745','#ffc107','#dc3545'],
                       borderWidth:2, borderColor:'#fff' }}] }},
  options:{{ responsive:true, maintainAspectRatio:false,
             plugins:{{ legend:{{ position:'bottom', labels:{{ boxWidth:10 }} }} }} }}
}});

// Aggregated trend
new Chart(document.getElementById('chartAggTrend'), {{
  type:'bar',
  data:{{
    labels: {json.dumps(agg_dates)},
    datasets:[
      {{ label:'Requests', data:{json.dumps(agg_req)}, backgroundColor:'rgba(244,129,32,.6)', yAxisID:'yR', borderRadius:2 }},
      {{ label:'Threats',  data:{json.dumps(agg_thr)}, backgroundColor:'rgba(220,53,69,.8)',  type:'line', yAxisID:'yT', tension:.3, pointRadius:2 }}
    ]
  }},
  options:{{ responsive:true, maintainAspectRatio:false,
    plugins:{{ legend:{{ position:'bottom', labels:{{ boxWidth:10 }} }} }},
    scales:{{
      yR:{{ type:'linear', position:'left',  beginAtZero:true, grid:{{ display:false }} }},
      yT:{{ type:'linear', position:'right', beginAtZero:true, grid:{{ drawOnChartArea:false }} }},
      x:{{ grid:{{ display:false }}, ticks:{{ maxTicksLimit:10 }} }}
    }}
  }}
}});

// Zone comparative charts
const zoneNames    = {json.dumps([z['name'] for z in zones_data])};
const zoneRequests = {json.dumps([z['analytics'].get('requests_total',0) for z in zones_data])};
const zoneThreats  = {json.dumps([z['analytics'].get('threats_total',0) for z in zones_data])};
const palette = ['#F48120','#0d6efd','#28a745','#6c757d','#dc3545','#6610f2','#d63384','#0dcaf0'];

new Chart(document.getElementById('chartZoneReq'), {{
  type:'bar',
  data:{{ labels:zoneNames,
          datasets:[{{ label:'Requests 7d', data:zoneRequests,
                       backgroundColor:zoneNames.map((_,i)=>palette[i%palette.length]),
                       borderRadius:4 }}] }},
  options:{{ responsive:true, maintainAspectRatio:false, plugins:{{ legend:{{ display:false }} }},
             scales:{{ y:{{ beginAtZero:true }}, x:{{ grid:{{ display:false }} }} }} }}
}});

new Chart(document.getElementById('chartZoneThr'), {{
  type:'bar',
  data:{{ labels:zoneNames,
          datasets:[{{ label:'Threats 7d', data:zoneThreats,
                       backgroundColor:'rgba(220,53,69,.7)', borderRadius:4 }}] }},
  options:{{ responsive:true, maintainAspectRatio:false, plugins:{{ legend:{{ display:false }} }},
             scales:{{ y:{{ beginAtZero:true }}, x:{{ grid:{{ display:false }} }} }} }}
}});

// Per-zone trends
{zone_trend_js}
</script>
</body>
</html>"""
    return html


# ---------------------------
# MAIN
# ---------------------------
def main():
    logging.info("Conectando a Cloudflare API...")

    # Verificar autenticación
    test = cf_get("/user/tokens/verify") if CF_TOKEN else cf_get("/user")
    if not test.get("success"):
        raise SystemExit(f"Error de autenticación: {test.get('errors')}")
    logging.info("  ✓ Autenticación OK")

    # Cuentas
    logging.info("Cargando cuentas...")
    accounts = fetch_accounts()
    if not accounts:
        # Token de zona solo — intentar con /zones
        logging.info("  Sin acceso a /accounts — usando /zones directamente")
        accounts = []

    # Miembros por cuenta
    members_by_account = {}
    for acc in accounts:
        aid = acc.get("id","")
        if aid:
            members_by_account[aid] = fetch_account_members(aid)
            logging.info("  Cuenta: %s (%d miembros)", acc.get("name",""), len(members_by_account[aid]))

    # Autodetect account_id si hay solo una cuenta
    global ACCOUNT_ID
    if not ACCOUNT_ID and len(accounts) == 1:
        ACCOUNT_ID = accounts[0]["id"]

    # Zonas
    logging.info("Cargando zonas...")
    zones = fetch_zones(ACCOUNT_ID)
    # Si no hay zonas con account_id filtrado, probar sin filtro
    if not zones and ACCOUNT_ID:
        logging.info("  Sin zonas en cuenta %s, probando sin filtro de cuenta...", ACCOUNT_ID)
        zones = fetch_zones("")
    # Si sigue sin zonas y hay múltiples cuentas, probar cada una
    if not zones and len(accounts) > 1:
        for acc in accounts:
            aid = acc.get("id", "")
            z = fetch_zones(aid)
            if z:
                logging.info("  Encontradas %d zonas en cuenta: %s", len(z), acc.get("name",""))
                zones.extend(z)
    # Debug: si todavía no hay zonas, mostrar info útil
    if not zones:
        logging.warning("  0 zonas encontradas. Verificando permisos del token...")
        # Mostrar resultado raw de /zones para debug
        raw = cf_get("/zones", {"per_page": 5})
        logging.warning("  /zones response: success=%s, result_info=%s, errors=%s",
                        raw.get("success"), raw.get("result_info"), raw.get("errors"))
        result = raw.get("result") or []
        if result:
            logging.info("  Zonas disponibles (primeras 5):")
            for z in result[:5]:
                logging.info("    - %s (id=%s, account=%s)", z.get("name"), z.get("id"), z.get("account",{}).get("name",""))
        else:
            logging.warning("  El token no tiene acceso a ninguna zona.")
            logging.warning("  Si sos partner/revendedor, necesitás un token con permisos sobre las zonas del cliente.")
            logging.warning("  Verificá en dash.cloudflare.com → API Tokens que el token tenga Zone:Read para las zonas correctas.")
        raise SystemExit("No se encontraron zonas.")
    logging.info("  %d zonas encontradas", len(zones))

    # Procesar cada zona
    logging.info("Procesando zonas (puede tomar unos minutos)...")
    zones_data = []
    for zone in zones:
        zd = process_zone(zone)
        zones_data.append(zd)
        logging.info("  ✓ %s — Score: %d/100 (%d OK, %d warn, %d risk)",
                     zd['name'], zd['score']['score'],
                     zd['score']['good'], zd['score']['warn'], zd['score']['bad'])

    # Zero Trust / ZTNA
    zt_data = process_zero_trust(ACCOUNT_ID)

    # Export HTML
    logging.info("Generando HTML...")
    html = generate_html_report(accounts, zones_data, members_by_account,
                                client_name=CLIENT_NAME, zt_data=zt_data)
    with open(OUT_HTML, "w", encoding="utf-8") as f:
        f.write(html)
    logging.info("HTML  → %s", OUT_HTML)

    # Export Excel
    logging.info("Generando Excel...")
    with pd.ExcelWriter(OUT_XLSX, engine="openpyxl") as w:
        # Summary
        pd.DataFrame([{
            "zones_total": len(zones_data),
            "zones_active": sum(1 for z in zones_data if z["status"]=="active"),
            "avg_score": round(sum(z["score"]["score"] for z in zones_data)/len(zones_data)) if zones_data else 0,
            "total_requests_7d": sum(z["analytics"].get("requests_total",0) for z in zones_data),
            "total_threats_7d":  sum(z["analytics"].get("threats_total",0) for z in zones_data),
        }]).to_excel(w, index=False, sheet_name="Summary")

        # Best practices per zone
        bp_rows = []
        for z in zones_data:
            for e in z["evaluations"]:
                if e:
                    bp_rows.append({
                        "zone":      z["name"],
                        "category":  e.get("category",""),
                        "setting":   e.get("label",""),
                        "status":    e.get("status",""),
                        "value":     e.get("value_str",""),
                        "tip":       e.get("tip",""),
                    })
        pd.DataFrame(bp_rows).to_excel(w, index=False, sheet_name="BestPractices")

        # Analytics per zone
        analytics_rows = []
        for z in zones_data:
            analytics_rows.append({
                "zone":              z["name"],
                "requests_total":    z["analytics"].get("requests_total",0),
                "requests_cached":   z["analytics"].get("requests_cached",0),
                "bandwidth_total_bytes": z["analytics"].get("bandwidth_total",0),
                "threats_total":     z["analytics"].get("threats_total",0),
                "pageviews":         z["analytics"].get("pageviews_total",0),
                "unique_visitors":   z["analytics"].get("uniques_total",0),
            })
        pd.DataFrame(analytics_rows).to_excel(w, index=False, sheet_name="Analytics_7d")

        # DNS records per zone
        dns_rows = []
        for z in zones_data:
            for r in z["dns_records"]:
                dns_rows.append({
                    "zone":    z["name"],
                    "type":    r.get("type",""),
                    "name":    r.get("name",""),
                    "content": r.get("content",""),
                    "proxied": r.get("proxied",""),
                    "ttl":     r.get("ttl",""),
                })
        pd.DataFrame(dns_rows).to_excel(w, index=False, sheet_name="DNS_Records")

        # WAF L7 Security Rules per zone
        waf_rows = []
        for z in zones_data:
            waf = z.get("waf_l7", {})
            for r in waf.get("custom_rules", []):
                waf_rows.append({"zone": z["name"], "category": "Custom Rules",
                    "description": r.get("description",""), "action": r.get("action",""),
                    "enabled": r.get("enabled",True), "expression": r.get("expression","")})
            for r in waf.get("rate_limiting", []):
                waf_rows.append({"zone": z["name"], "category": "Rate Limiting",
                    "description": r.get("description",""), "action": r.get("action",""),
                    "enabled": r.get("enabled",True), "expression": r.get("expression","")})
            for r in waf.get("managed_rules", []):
                waf_rows.append({"zone": z["name"], "category": "Managed Rules",
                    "description": r.get("description",""), "action": r.get("action",""),
                    "enabled": r.get("enabled",True), "overrides": r.get("overrides",0)})
            for r in waf.get("ip_access_rules", []):
                waf_rows.append({"zone": z["name"], "category": "IP Access",
                    "description": r.get("notes",""), "action": r.get("mode",""),
                    "enabled": True, "target": r.get("value","")})
        pd.DataFrame(waf_rows).to_excel(w, index=False, sheet_name="WAF_Security_Rules")

        # Recommendations
        recs = generate_recommendations(zones_data, zt_data or _empty_zt())
        if recs:
            recs_rows = [{
                "severity":   r.get("severity",""),
                "category":   r.get("category",""),
                "zone":       r.get("zone",""),
                "finding":    r.get("title",""),
                "detail":     r.get("detail",""),
                "mitigation": r.get("mitigation",""),
            } for r in recs]
            pd.DataFrame(recs_rows).to_excel(w, index=False, sheet_name="Recommendations")

            # Roadmap — mismos hallazgos agrupados por fase, para seguimiento de proyecto
            roadmap_rows = [{
                "fase":       r.get("phase_label",""),
                "ventana":    r.get("phase_window",""),
                "severity":   r.get("severity",""),
                "esfuerzo":   EFFORT_LABELS.get(r.get("effort",""), r.get("effort","")),
                "category":   r.get("category",""),
                "zone":       r.get("zone",""),
                "finding":    r.get("title",""),
                "mitigation": r.get("mitigation",""),
                "owner":      "",
                "target_date": "",
            } for r in sorted(recs, key=lambda r: (PHASE_ORDER.index(r.get("phase","largo")),
                                                    SEVERITY_ORDER.get(r.get("severity","info"), 99)))]
            pd.DataFrame(roadmap_rows).to_excel(w, index=False, sheet_name="Roadmap")

        # Zero Trust - Access Apps
        zt_apps_rows = []
        for app in (zt_data or {}).get("apps", []):
            policies_str = "; ".join(
                f'{p.get("decision","").upper()}: {p.get("name","")}'
                for p in app.get("policies", [])
            )
            zt_apps_rows.append({
                "name":       app.get("name",""),
                "type":       app.get("type",""),
                "domain":     app.get("domain",""),
                "session":    app.get("session_duration",""),
                "policies":   app.get("policies_count",0),
                "policy_detail": policies_str,
                "created":    app.get("created",""),
            })
        if zt_apps_rows:
            pd.DataFrame(zt_apps_rows).to_excel(w, index=False, sheet_name="ZT_Access_Apps")

        # Zero Trust - Tunnels
        zt_tunnel_rows = []
        for t in (zt_data or {}).get("tunnels", []):
            zt_tunnel_rows.append({
                "name":        t.get("name",""),
                "status":      t.get("status",""),
                "connections": t.get("connections",0),
                "created":     t.get("created",""),
            })
        if zt_tunnel_rows:
            pd.DataFrame(zt_tunnel_rows).to_excel(w, index=False, sheet_name="ZT_Tunnels")

        # Zero Trust - Gateway Rules
        zt_gw_rows = []
        for r in (zt_data or {}).get("gw_rules", []):
            zt_gw_rows.append({
                "name":        r.get("name",""),
                "action":      r.get("action",""),
                "traffic":     r.get("traffic",""),
                "enabled":     r.get("enabled", True),
                "description": r.get("description",""),
                "precedence":  r.get("precedence",0),
            })
        if zt_gw_rows:
            pd.DataFrame(zt_gw_rows).to_excel(w, index=False, sheet_name="ZT_Gateway_Rules")

    logging.info("Excel → %s", OUT_XLSX)
    logging.info("✓ Health check completo.")

if __name__ == "__main__":
    main()
