# -*- coding: utf-8 -*-
"""Consolidation des collectes de clusters Kubernetes et OpenShift (format cmdb-cluster/1).

Les documents viennent de cmdb_k8s_collector.py (dépôt cmdb-k8s-collector) : un par cluster, un par
namespace, rangés dans le même magasin et les mêmes lots que les serveurs. Ils sont lus à part
(Store.k8s) et remplissent les tables k8s_* ; les serveurs ne sont pas touchés.

  k8s_clusters    un cluster par ligne : version, fin de support, nœuds, opérateurs, état
  k8s_nodes       nœuds, rapprochés des serveurs inventoriés (machine-id, adresse IP)
  k8s_operators   ClusterOperators (OpenShift) et opérateurs OLM
  k8s_namespaces  namespaces : rattachement, contenu, ressources demandées
  k8s_workloads   charges (Deployment, StatefulSet, DaemonSet, CronJob, DeploymentConfig)
  k8s_images      images par conteneur, avec leur digest quand un pod tourne
  k8s_exposures   Routes, Ingress, Services exposés hors du cluster, certificats d'entrée
  k8s_storage     volumes demandés (PVC)
  k8s_access      qui a quel rôle (RoleBindings, ClusterRoleBindings notables)
  k8s_findings    constats à traiter (fin de support, opérateurs dégradés, conteneurs privilégiés…)"""
import datetime as dt
import re

SCHEMA = """
CREATE TABLE k8s_clusters (app TEXT, platform TEXT, cluster TEXT, distribution TEXT, version TEXT, version_source TEXT,
  kubernetes_version TEXT, channel TEXT, infra_platform TEXT, network_type TEXT, api_url TEXT, access TEXT, nodes INTEGER,
  nodes_not_ready INTEGER, namespaces INTEGER, namespaces_unmapped INTEGER, pods INTEGER, workloads INTEGER,
  operators INTEGER, operators_degraded INTEGER, updates_available TEXT, upgradeable TEXT, eol_product TEXT, eol_cycle TEXT,
  eol TEXT, extended TEXT, eol_days_left INTEGER, eol_status TEXT, api_cert_not_after TEXT, api_cert_days_left INTEGER,
  visibility_gaps TEXT, collected_at TEXT, collector_version TEXT, run_id TEXT, source_file TEXT);
CREATE TABLE k8s_nodes (app TEXT, platform TEXT, cluster TEXT, node TEXT, roles TEXT, ready TEXT, schedulable INTEGER,
  pressure TEXT, os_image TEXT, kernel TEXT, container_runtime TEXT, kubelet TEXT, arch TEXT, cpu REAL, memory_gb REAL,
  pods_capacity INTEGER, zone TEXT, instance_type TEXT, internal_ip TEXT, system_uuid TEXT, machine_id TEXT,
  cmdb_app TEXT, cmdb_platform TEXT, cmdb_host TEXT, created TEXT);
CREATE TABLE k8s_operators (app TEXT, platform TEXT, cluster TEXT, kind TEXT, namespace TEXT, name TEXT, display TEXT,
  version TEXT, channel TEXT, source TEXT, approval TEXT, status TEXT, pending TEXT, message TEXT);
CREATE TABLE k8s_namespaces (app TEXT, platform TEXT, cluster TEXT, namespace TEXT, mapped_by TEXT, system INTEGER,
  phase TEXT, created TEXT, requester TEXT, workloads INTEGER, pods INTEGER, pods_not_running INTEGER, containers INTEGER,
  images INTEGER, services INTEGER, routes INTEGER, ingresses INTEGER, pvcs INTEGER, storage_gb REAL, cpu_requests REAL,
  cpu_limits REAL, memory_requests_gb REAL, memory_limits_gb REAL, quota TEXT, network_policies INTEGER, collected_at TEXT);
CREATE TABLE k8s_workloads (app TEXT, platform TEXT, cluster TEXT, namespace TEXT, kind TEXT, name TEXT, replicas INTEGER,
  ready INTEGER, images TEXT, service_account TEXT, schedule TEXT, created TEXT, privileged INTEGER, host_access TEXT,
  no_limits INTEGER, no_probes INTEGER, mutable_tag INTEGER, issues TEXT);
CREATE TABLE k8s_images (app TEXT, platform TEXT, cluster TEXT, namespace TEXT, workload_kind TEXT, workload TEXT,
  container TEXT, init INTEGER, image TEXT, registry TEXT, repository TEXT, tag TEXT, digest TEXT, pods INTEGER);
CREATE TABLE k8s_exposures (app TEXT, platform TEXT, cluster TEXT, namespace TEXT, kind TEXT, name TEXT, type TEXT,
  host TEXT, path TEXT, port TEXT, target TEXT, tls TEXT, insecure_policy TEXT, cert_cn TEXT, cert_issuer TEXT,
  cert_not_after TEXT, cert_days_left INTEGER, admitted TEXT);
CREATE TABLE k8s_storage (app TEXT, platform TEXT, cluster TEXT, namespace TEXT, pvc TEXT, storage_class TEXT,
  size_gb REAL, access_modes TEXT, phase TEXT, volume TEXT);
CREATE TABLE k8s_access (app TEXT, platform TEXT, cluster TEXT, namespace TEXT, binding TEXT, role_kind TEXT, role TEXT,
  subject_kind TEXT, subject TEXT, subject_namespace TEXT);
CREATE TABLE k8s_findings (app TEXT, platform TEXT, cluster TEXT, namespace TEXT, kind TEXT, name TEXT, severity TEXT,
  finding TEXT);
"""
TABLES = ("k8s_clusters", "k8s_nodes", "k8s_operators", "k8s_namespaces", "k8s_workloads", "k8s_images", "k8s_exposures",
          "k8s_storage", "k8s_access", "k8s_findings")
EOL_SOON_DAYS = 180
CERT_SOON_DAYS = 30
NOTABLE_ROLES = ("cluster-admin", "admin", "edit", "self-provisioner", "cluster-reader", "view")
SEV = ("risque", "attention", "info")


def quantity(q):
    if q is None:
        return None
    m = re.match(r"^([0-9.]+)([a-zA-Z]*)$", str(q))
    if not m:
        return None
    mult = {"": 1, "m": 1e-3, "k": 1e3, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15,
            "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4, "Pi": 1024 ** 5, "n": 1e-9, "u": 1e-6}.get(m.group(2))
    return None if mult is None else float(m.group(1)) * mult


def gb(q):
    v = quantity(q)
    return None if v is None else round(v / 1024 ** 3, 2)


def split_image(ref):
    """registry.exemple.test:5000/ns/app:1.2@sha256:… -> (registre, dépôt, tag, digest)"""
    ref = ref or ""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    first, _, rest = ref.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = "docker.io", ref
    tag = None
    if ":" in path.rsplit("/", 1)[-1]:
        path, tag = path.rsplit(":", 1)
    return registry, path, tag, digest


def days_left(iso, today):
    if not iso:
        return None
    try:
        return (dt.date.fromisoformat(iso[:10]) - today).days
    except ValueError:
        return None


def eol_of(ref, dist, version):
    """(produit, cycle) du référentiel cmdb_eol.csv pour un cluster, ou (None, None)."""
    product = "openshift" if dist == "openshift" else ("kubernetes" if dist == "kubernetes" else None)
    m = re.match(r"^v?(\d+)\.(\d+)", version or "")
    if not product or not m or product not in ref:
        return product, None
    cycle = "%s.%s" % m.groups()
    return product, cycle if cycle in ref[product] else None


def build(db, docs, ref, today=None):
    """docs : (clé, document, source) des collectes retenues (Store.k8s_current)."""
    today = today or dt.date.today()
    rows = dict((t, []) for t in TABLES)
    clusters, namespaces = [], []
    for _key, doc, src in docs:
        (clusters if doc.get("kind") == "cluster" else namespaces).append((doc, src))
    # Nœuds -> serveurs inventoriés : machine-id d'abord (le même /etc/machine-id), adresse IP sinon
    by_mid, by_ip = {}, {}
    for app, pf, host, mid, ips in db.execute("SELECT app, platform, host, machine_id, ip_addresses FROM hosts"):
        if mid:
            by_mid[mid.lower()] = (app, pf, host)
        for ip in (ips or "").replace(",", " ").split():
            by_ip.setdefault(ip.split("/")[0], (app, pf, host))
    ns_count = {}
    for doc, _src in namespaces:
        ns_count.setdefault(doc["meta"].get("cluster"), []).append(doc)

    def finding(app, pf, cluster, ns, kind, name, sev, text):
        rows["k8s_findings"].append((app, pf, cluster, ns, kind, name, sev, text))

    for doc, src in clusters:
        meta, c = doc.get("meta") or {}, doc.get("cluster") or {}
        tags = meta.get("tags") or {}
        app, pf, name = tags.get("app"), tags.get("platform"), meta.get("cluster") or c.get("name")
        osh = c.get("openshift") or {}
        nodes = doc.get("nodes") or []
        cos = doc.get("cluster_operators") or []
        degraded = [o for o in cos if o.get("degraded") == "True" or o.get("available") == "False"]
        product, cycle = eol_of(ref, c.get("distribution"), c.get("version"))
        eol = extended = left = status = None
        if cycle:
            eol, extended = ref[product][cycle]
            end = extended or eol
            left = days_left(end, today)
            status = "expiré" if left < 0 else ("bientôt" if left <= EOL_SOON_DAYS else "supporté")
        api_cert = next((t.get("certificate") for t in doc.get("tls_endpoints") or [] if t.get("endpoint") == "API" and t.get("certificate")), None)
        cert_left = days_left((api_cert or {}).get("not_after"), today)
        vis = meta.get("visibility") or {}
        gaps = sorted(k for k, v in vis.items() if v not in ("ok", "absent", "non demandé", "par namespace", "projets visibles"))
        nsd = ns_count.get(name, [])
        unmapped = [d for d in nsd if (d["meta"].get("tags") or {}).get("app") in (None, "NA")]
        rows["k8s_clusters"].append((
            app, pf, name, c.get("distribution"), c.get("version"), c.get("version_source"), c.get("kubernetes_version"),
            osh.get("channel"), (c.get("infrastructure") or {}).get("platform"), (c.get("network") or {}).get("type"),
            meta.get("api_url"), meta.get("access"), len(nodes), sum(1 for n in nodes if n.get("ready") != "True"),
            len(nsd), len(unmapped), sum(len(d.get("pods") or []) for d in nsd), sum(len(d.get("workloads") or []) for d in nsd),
            len(cos) + len(doc.get("csvs") or []), len(degraded), ", ".join(osh.get("available_updates") or []) or None,
            (osh.get("conditions") or {}).get("Upgradeable"), product, cycle, eol, extended, left, status,
            (api_cert or {}).get("not_after"), cert_left, ", ".join("%s (%s)" % (k, vis[k]) for k in gaps) or None,
            meta.get("started_at"), meta.get("collector_version"), meta.get("run_id"), src))
        if status == "expiré":
            finding(app, pf, name, None, "Cluster", name, "risque", "%s %s hors support depuis le %s" % (product, cycle, extended or eol))
        elif status == "bientôt":
            finding(app, pf, name, None, "Cluster", name, "attention", "%s %s : fin de support le %s (%d jours)" % (product, cycle, extended or eol, left))
        elif c.get("distribution") in ("openshift", "kubernetes") and not cycle:
            finding(app, pf, name, None, "Cluster", name, "info", "version %s absente du référentiel des fins de support" % (c.get("version") or "?"))
        if (osh.get("conditions") or {}).get("Failing") == "True":
            finding(app, pf, name, None, "Cluster", name, "risque", "mise à jour du cluster en échec (ClusterVersion Failing)")
        for o in degraded:
            finding(app, pf, name, None, "ClusterOperator", o.get("name"), "risque",
                    "opérateur %s%s" % ("dégradé" if o.get("degraded") == "True" else "indisponible", " : " + o["message"] if o.get("message") else ""))
        if api_cert and cert_left is not None and cert_left <= CERT_SOON_DAYS:
            finding(app, pf, name, None, "API", name, "risque" if cert_left < 0 else "attention",
                    "certificat de l'API %s le %s" % ("expiré" if cert_left < 0 else "expire", api_cert["not_after"][:10]))
        if gaps:
            finding(app, pf, name, None, "Cluster", name, "info", "non lu par le compte de collecte : " + ", ".join(gaps))
        for n in nodes:
            ip = ((n.get("addresses") or {}).get("InternalIP") or [None])[0]
            host = by_mid.get((n.get("machine_id") or "").lower()) or by_ip.get(ip) or (None, None, None)
            lb = n.get("labels") or {}
            cap = n.get("capacity") or {}
            rows["k8s_nodes"].append((app, pf, name, n.get("name"), ",".join(n.get("roles") or []), n.get("ready"),
                                      0 if n.get("unschedulable") else 1, ",".join(n.get("pressure") or []) or None,
                                      n.get("os_image"), n.get("kernel"), n.get("container_runtime"), n.get("kubelet"), n.get("arch"),
                                      quantity(cap.get("cpu")), gb(cap.get("memory")), int(quantity(cap.get("pods")) or 0) or None,
                                      lb.get("topology.kubernetes.io/zone"), lb.get("node.kubernetes.io/instance-type"), ip,
                                      n.get("system_uuid"), n.get("machine_id"), host[0], host[1], host[2], n.get("created")))
            if n.get("ready") != "True":
                finding(app, pf, name, None, "Node", n.get("name"), "risque", "nœud non prêt (Ready=%s)" % n.get("ready"))
            elif n.get("pressure"):
                finding(app, pf, name, None, "Node", n.get("name"), "attention", "nœud sous pression : " + ", ".join(n["pressure"]))
        for o in cos:
            st = "dégradé" if o.get("degraded") == "True" else ("indisponible" if o.get("available") == "False" else
                                                               ("en cours" if o.get("progressing") == "True" else "ok"))
            rows["k8s_operators"].append((app, pf, name, "ClusterOperator", None, o.get("name"), None,
                                          (o.get("versions") or {}).get("operator"), None, None, None, st, None, o.get("message")))
        subs = dict(((s.get("namespace"), s.get("installed_csv")), s) for s in doc.get("subscriptions") or [])
        for x in doc.get("csvs") or []:
            s = subs.get((x.get("namespace"), x.get("name"))) or {}
            pending = s.get("current_csv") if s.get("current_csv") and s.get("current_csv") != x.get("name") else None
            rows["k8s_operators"].append((app, pf, name, "OLM", x.get("namespace"), x.get("name"), x.get("display"), x.get("version"),
                                          s.get("channel"), s.get("source"), s.get("approval"), x.get("phase"), pending, None))
            if x.get("phase") and x.get("phase") != "Succeeded":
                finding(app, pf, name, x.get("namespace"), "Operator", x.get("name"), "attention", "opérateur OLM en phase %s" % x["phase"])
        for b in doc.get("cluster_role_bindings") or []:
            subj = [s for s in b.get("subjects") or [] if not (s.get("name") or "").startswith("system:")
                    and not (s.get("kind") == "ServiceAccount" and re.match(r"^(openshift|kube)-|^(openshift|kube-system)$", s.get("namespace") or ""))]
            if not subj or b.get("role") not in NOTABLE_ROLES and not b.get("role", "").startswith("cmdb"):
                continue
            for s in subj:
                rows["k8s_access"].append((app, pf, name, None, b.get("name"), b.get("role_kind"), b.get("role"),
                                           s.get("kind"), s.get("name"), s.get("namespace")))
        for t in doc.get("tls_endpoints") or []:
            ce = t.get("certificate") or {}
            rows["k8s_exposures"].append((app, pf, name, None, t.get("endpoint"), name, "TLS", t.get("host"), None, str(t.get("port") or ""),
                                          None, "oui" if ce else None, None, ce.get("cn"), ce.get("issuer"), ce.get("not_after"),
                                          days_left(ce.get("not_after"), today), t.get("error")))

    for doc, _src in namespaces:
        meta = doc.get("meta") or {}
        tags = meta.get("tags") or {}
        app, pf, cl, nsn = tags.get("app"), tags.get("platform"), meta.get("cluster"), meta.get("namespace")
        ns = doc.get("namespace") or {}
        system = bool(ns.get("system"))
        pods = doc.get("pods") or []
        wl = doc.get("workloads") or []
        imgs = set()
        # Images : pods en marche (avec digest), puis modèles des charges sans pod (CronJob, charge arrêtée)
        seen = {}
        for p in pods:
            for c in p.get("containers") or []:
                k = (p.get("workload_kind") or p.get("owner_kind") or "Pod", p.get("workload") or p.get("owner") or p.get("name"), c.get("name"), c.get("image"))
                digest = (c.get("image_id") or "").rpartition("@")[2] or None
                e = seen.setdefault(k, {"init": c.get("init"), "digest": None, "pods": 0})
                e["pods"] += 1
                e["digest"] = e["digest"] or (digest if digest and digest.startswith("sha256:") else None)
        for w in wl:
            for c in (w.get("containers") or []) + [dict(x, init=True) for x in w.get("init_containers") or []]:
                seen.setdefault((w.get("kind"), w.get("name"), c.get("name"), c.get("image")), {"init": c.get("init", False), "digest": None, "pods": 0})
        for (wk, wn, cn, image), e in sorted(seen.items(), key=lambda x: tuple(str(v) for v in x[0])):
            reg, repo, tag, dg = split_image(image)
            imgs.add(image)
            rows["k8s_images"].append((app, pf, cl, nsn, wk, wn, cn, 1 if e["init"] else 0, image, reg, repo, tag, dg or e["digest"], e["pods"]))
        cpu_r = cpu_l = mem_r = mem_l = 0.0
        for w in wl:
            n = w.get("replicas") if w.get("replicas") is not None else (w.get("desired") or 1)
            if w.get("kind") == "CronJob":
                n = 0
            conts = w.get("containers") or []
            images = sorted(set(c.get("image") or "" for c in conts))
            for c in conts:
                r = c.get("resources") or {}
                cpu_r += (quantity((r.get("requests") or {}).get("cpu")) or 0) * n
                cpu_l += (quantity((r.get("limits") or {}).get("cpu")) or 0) * n
                mem_r += (quantity((r.get("requests") or {}).get("memory")) or 0) * n
                mem_l += (quantity((r.get("limits") or {}).get("memory")) or 0) * n
            priv = any((c.get("security") or {}).get("privileged") for c in conts)
            host = ",".join(k for k, f in (("réseau", "host_network"), ("PID", "host_pid"), ("IPC", "host_ipc")) if w.get(f))
            hostpath = [v.get("ref") for v in w.get("volumes") or [] if v.get("type") == "hostPath"]
            if hostpath:
                host = ",".join(filter(None, [host, "hostPath " + ",".join(str(x) for x in hostpath)]))
            no_limits = any(not (c.get("resources") or {}).get("limits") for c in conts)
            no_probes = w.get("kind") not in ("CronJob",) and any(not (c.get("probes") or {}).get("readiness") for c in conts)
            mutable = [c.get("image") for c in conts if c.get("image") and "@" not in c["image"]
                       and (split_image(c["image"])[2] in (None, "latest"))]
            issues = []
            if priv:
                issues.append("conteneur privilégié")
            if host:
                issues.append("accès à l'hôte : " + host)
            if mutable:
                issues.append("image sans version fixe : " + ", ".join(mutable))
            if no_limits:
                issues.append("sans limites de ressources")
            if no_probes:
                issues.append("sans sonde de disponibilité")
            want = w.get("replicas") if w.get("replicas") is not None else w.get("desired")
            if want and (w.get("ready") or 0) < want and w.get("kind") != "CronJob":
                issues.append("%s/%s répliques prêtes" % (w.get("ready") or 0, want))
            rows["k8s_workloads"].append((app, pf, cl, nsn, w.get("kind"), w.get("name"), want, w.get("ready"), " ".join(images),
                                          w.get("service_account"), w.get("schedule"), w.get("created"), 1 if priv else 0, host or None,
                                          1 if no_limits else 0, 1 if no_probes else 0, 1 if mutable else 0, "; ".join(issues) or None))
            if not system:
                if priv:
                    finding(app, pf, cl, nsn, w.get("kind"), w.get("name"), "risque", "conteneur privilégié")
                if host:
                    finding(app, pf, cl, nsn, w.get("kind"), w.get("name"), "attention", "accès à l'hôte : " + host)
                if mutable:
                    finding(app, pf, cl, nsn, w.get("kind"), w.get("name"), "attention", "image sans version fixe (latest ou sans tag) : " + ", ".join(mutable))
                if want and (w.get("ready") or 0) < want and w.get("kind") != "CronJob":
                    finding(app, pf, cl, nsn, w.get("kind"), w.get("name"), "attention", "%s/%s répliques prêtes" % (w.get("ready") or 0, want))
        storage = 0.0
        for v in doc.get("pvcs") or []:
            size = gb(v.get("capacity") or v.get("requested"))
            storage += size or 0
            rows["k8s_storage"].append((app, pf, cl, nsn, v.get("name"), v.get("storage_class"), size, ",".join(v.get("access_modes") or []),
                                        v.get("phase"), v.get("volume")))
            if v.get("phase") and v["phase"] != "Bound" and not system:
                finding(app, pf, cl, nsn, "PersistentVolumeClaim", v.get("name"), "attention", "volume en état %s" % v["phase"])
        for r in doc.get("routes") or []:
            t = r.get("tls") or {}
            ce = t.get("certificate") or {}
            left = days_left(ce.get("not_after"), today)
            adm = ",".join("%s:%s" % (a.get("router"), "oui" if a.get("admitted") else "non") for a in r.get("admitted") or []) or None
            rows["k8s_exposures"].append((app, pf, cl, nsn, "Route", r.get("name"), t.get("termination") or "http", r.get("host"), r.get("path"),
                                          str(r.get("target_port") or ""), "%s/%s" % ((r.get("to") or {}).get("kind"), (r.get("to") or {}).get("name")),
                                          t.get("termination"), t.get("insecure_policy"), ce.get("cn"), ce.get("issuer"), ce.get("not_after"), left, adm))
            if left is not None and left <= CERT_SOON_DAYS:
                finding(app, pf, cl, nsn, "Route", r.get("name"), "risque" if left < 0 else "attention",
                        "certificat de %s %s le %s" % (r.get("host"), "expiré" if left < 0 else "expire", ce["not_after"][:10]))
            if t and t.get("insecure_policy") == "Allow" and not system:
                finding(app, pf, cl, nsn, "Route", r.get("name"), "attention", "%s accepte aussi le HTTP en clair (insecureEdgeTerminationPolicy: Allow)" % r.get("host"))
        for i in doc.get("ingresses") or []:
            tls_hosts = set(h for t in i.get("tls") or [] for h in t.get("hosts") or [])
            for r in i.get("rules") or []:
                rows["k8s_exposures"].append((app, pf, cl, nsn, "Ingress", i.get("name"), i.get("class"), r.get("host"), r.get("path"),
                                              str(r.get("port") or ""), "Service/%s" % r.get("service"), "oui" if r.get("host") in tls_hosts else None,
                                              None, None, None, None, None, None))
        for s in doc.get("services") or []:
            if s.get("type") in ("NodePort", "LoadBalancer") or s.get("external_ips"):
                for p in s.get("ports") or [{}]:
                    rows["k8s_exposures"].append((app, pf, cl, nsn, "Service", s.get("name"), s.get("type"),
                                                  ",".join((s.get("load_balancer") or []) + (s.get("external_ips") or [])) or None, None,
                                                  str(p.get("node_port") or p.get("port") or ""), str(p.get("target") or ""), None, None,
                                                  None, None, None, None, None))
        for b in doc.get("role_bindings") or []:
            for s in b.get("subjects") or []:
                rows["k8s_access"].append((app, pf, cl, nsn, b.get("name"), b.get("role_kind"), b.get("role"), s.get("kind"), s.get("name"), s.get("namespace")))
        quotas = []
        for q in doc.get("quotas") or []:
            for k in sorted(q.get("hard") or {}):
                quotas.append("%s %s/%s" % (k, (q.get("used") or {}).get(k, "?"), q["hard"][k]))
        not_running = sum(1 for p in pods if p.get("phase") not in ("Running", "Succeeded"))
        rows["k8s_namespaces"].append((app, pf, cl, nsn, ns.get("mapped_by"), 1 if system else 0, ns.get("phase"), ns.get("created"),
                                       ns.get("requester"), len(wl), len(pods), not_running, sum(len(p.get("containers") or []) for p in pods),
                                       len(imgs), len(doc.get("services") or []), len(doc.get("routes") or []), len(doc.get("ingresses") or []),
                                       len(doc.get("pvcs") or []), round(storage, 2) or None, round(cpu_r, 3) or None, round(cpu_l, 3) or None,
                                       round(mem_r / 1024 ** 3, 2) or None, round(mem_l / 1024 ** 3, 2) or None, "; ".join(quotas) or None,
                                       len(doc.get("network_policies") or []), meta.get("started_at")))
        if app in (None, "NA"):
            finding(app, pf, cl, nsn, "Namespace", nsn, "attention",
                    "namespace rattaché à aucune application (étiquette cmdb/app ou règle de rattachement à ajouter)")
        if not system and not doc.get("network_policies") and pods:
            finding(app, pf, cl, nsn, "Namespace", nsn, "info", "aucune NetworkPolicy : tous les flux entre namespaces sont permis")
    for t in TABLES:
        if rows[t]:
            n = len(rows[t][0])
            db.executemany("INSERT INTO %s VALUES (%s)" % (t, ",".join("?" * n)), rows[t])
    return dict((t, len(rows[t])) for t in TABLES)
