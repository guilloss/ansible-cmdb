# -*- coding: utf-8 -*-
"""Clusters Kubernetes / OpenShift (format cmdb-cluster/1) : lecture, tables k8s_*, rapport.

Les documents de tests/fixtures/k8s/ sont la sortie réelle de cmdb_k8s_collector.py (dépôt
cmdb-k8s-collector) contre son faux serveur d'API : deux clusters, OpenShift 4.16 et Kubernetes 1.30.
C'est le contrat entre les deux projets : les régénérer quand le format change."""
import glob
import gzip
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest

from tests import fleet
from tests.common import ROOT, TOOLS

FIX = os.path.join(ROOT, "tests", "fixtures", "k8s")
RID = "20261201T080000Z-k8s0"


def write_k8s(store):
    for p in sorted(glob.glob(os.path.join(FIX, "*.json"))):
        app, pf, folder = os.path.basename(p)[:-5].split("__")
        d = os.path.join(store, app, pf, folder)
        os.makedirs(d, exist_ok=True)
        with open(p, "rb") as f:
            raw = gzip.compress(f.read())
        for name in (RID + ".json.gz", "latest.json.gz"):
            with open(os.path.join(d, name), "wb") as f:
                f.write(raw)
    rd = os.path.join(store, "_runs", RID)
    os.makedirs(rd, exist_ok=True)
    with open(os.path.join(rd, "_run.json"), "w") as f:
        json.dump({"run_id": RID, "started_at": "2026-12-01T08:00:00Z", "collector": "k8s"}, f)
    for cl, st in (("ocp-test", "ok"), ("k8s-test", "ok"), ("ocp-hs", "failed")):
        with open(os.path.join(rd, "CLUSTERS__%s__%s.json" % (cl, cl)), "w") as f:
            json.dump({"run_id": RID, "host": cl, "app": "CLUSTERS", "platform": cl, "status": st, "collector": "k8s",
                       "detail": None if st == "ok" else "connexion : délai dépassé", "kind": "cluster"}, f)


class K8s(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="cmdbk")
        store, cls.out = os.path.join(cls.d, "store"), os.path.join(cls.d, "build")
        h = fleet.app_host()
        h["os"]["machine_id"] = "m4c4c4544-0002"   # même machine-id que le nœud worker-1 : nœud rapproché du serveur
        fleet.write_store(store, [h])
        write_k8s(store)
        cls.log = subprocess.check_output([sys.executable, os.path.join(TOOLS, "cmdb_build.py"), "--store", store, "--out", cls.out],
                                          stderr=subprocess.STDOUT).decode("utf-8")
        cls.db = sqlite3.connect(os.path.join(cls.out, "cmdb.sqlite"))
        routes = ["clusters", "clusters?onglet=clusters", "clusters?onglet=noeuds", "clusters?onglet=operateurs", "clusters?onglet=namespaces",
                  "clusters?onglet=charges", "clusters?onglet=images", "clusters?onglet=exposition", "clusters?onglet=stockage",
                  "clusters?onglet=droits", "accueil", "alertes", "clusters?onglet=namespaces&app=APPDEMO&pf=prod"]
        res = subprocess.check_output(["node", os.path.join(ROOT, "tests", "report_harness.js"), os.path.join(cls.out, "cmdb_rapport.html")] + routes)
        cls.pages = json.loads(res.decode("utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        shutil.rmtree(cls.d, ignore_errors=True)

    def q(self, sql, *a):
        return self.db.execute(sql, a).fetchall()

    def test_lecture(self):
        self.assertIn("Clusters         : 2 cluster(s), 12 namespace(s)", self.log)
        self.assertNotIn("format cmdb-cluster/1 inconnu", self.log)
        # Les serveurs ne sont pas touchés : un seul hôte
        self.assertEqual(self.q("SELECT COUNT(*) FROM hosts")[0][0], 1)

    def test_clusters(self):
        r = dict((c, (d, v, k, e, x)) for c, d, v, k, e, x in self.q(
            "SELECT cluster, distribution, version, eol_cycle, eol, extended FROM k8s_clusters"))
        self.assertEqual(r["ocp-test"], ("openshift", "4.16.21", "4.16", "2025-12-27", "2026-06-27"))
        self.assertEqual(r["k8s-test"][:3], ("kubernetes", "v1.30.6", "1.30"))
        n = self.q("SELECT nodes, namespaces, namespaces_unmapped, operators_degraded, updates_available FROM k8s_clusters WHERE cluster = 'ocp-test'")[0]
        self.assertEqual(n, (3, 6, 2, 1, "4.16.30, 4.16.33"))

    def test_noeud_rapproche_du_serveur(self):
        self.assertEqual(self.q("SELECT cmdb_host FROM k8s_nodes WHERE cluster = 'ocp-test' AND node = 'worker-1'"), [("app1.exemple.test",)])
        # Les deux clusters de test ont les mêmes nœuds (fixtures) : worker-1 rapproché dans chacun
        self.assertEqual(self.q("SELECT COUNT(*) FROM k8s_nodes WHERE cmdb_host IS NULL")[0][0], 4)

    def test_namespaces_et_charges(self):
        ns = dict((n, (a, p, m)) for a, p, n, m in self.q("SELECT app, platform, namespace, mapped_by FROM k8s_namespaces WHERE cluster = 'ocp-test'"))
        self.assertEqual(ns["appdemo-prod"], ("APPDEMO", "prod", "étiquette"))
        self.assertEqual(ns["kube-system"][0], "CLUSTERS")
        self.assertEqual(ns["factu"][0], "NA")
        w = dict((n, (p, h, m)) for n, p, h, m in self.q("SELECT name, privileged, host_access, mutable_tag FROM k8s_workloads WHERE cluster = 'ocp-test' AND namespace = 'appdemo-prod'"))
        self.assertEqual(w["batch-latest"], (1, "réseau", 1))
        self.assertEqual(w["front"], (0, None, 0))
        cpu = self.q("SELECT cpu_requests, memory_requests_gb FROM k8s_namespaces WHERE cluster = 'ocp-test' AND namespace = 'appdemo-prod'")[0]
        self.assertEqual(cpu, (1.25, 2.5))   # 2 front + 1 batch + 1 db + 1 legacy (CronJob non compté), 250m / 512Mi chacun
        img = self.q("SELECT registry, repository, tag, digest, pods FROM k8s_images WHERE cluster = 'ocp-test' AND namespace = 'appdemo-prod' AND workload = 'front'")
        self.assertEqual(img, [("registry.exemple.test", "appdemo/front", "1.4.2", "sha256:" + "a1" * 32, 2)])

    def test_exposition_et_droits(self):
        r = self.q("SELECT host, tls, cert_cn, cert_not_after FROM k8s_exposures WHERE kind = 'Route' AND namespace = 'appdemo-prod'")
        self.assertEqual(r, [("front-appdemo-prod.apps.ocp.exemple.test", "edge", "app.apps.ocp.exemple.test", "2026-12-15T00:00:00Z")])
        self.assertEqual(self.q("SELECT host, port FROM k8s_exposures WHERE kind = 'Service' AND cluster = 'k8s-test' AND namespace = 'appdemo-prod'"),
                         [(None, "30432")])
        adm = self.q("SELECT subject FROM k8s_access WHERE cluster = 'ocp-test' AND namespace IS NULL")
        # kube:admin (administrateur temporaire d'OpenShift) est montré : comptes system:* et des namespaces de la plateforme écartés
        self.assertEqual(sorted(adm), [("admins-plateforme",), ("cmdb",), ("kube:admin",)])
        self.assertEqual(self.q("SELECT COUNT(*) FROM k8s_storage")[0][0], 6)

    def test_constats(self):
        f = self.q("SELECT cluster, namespace, name, severity, finding FROM k8s_findings")
        txt = "\n".join("|".join(str(x) for x in r) for r in f)
        self.assertIn("ocp-test|None|monitoring|risque|opérateur dégradé : Prometheus pas prêt", txt)
        self.assertIn("ocp-test|appdemo-prod|batch-latest|risque|conteneur privilégié", txt)
        self.assertIn("namespace rattaché à aucune application", txt)
        self.assertIn("kubernetes 1.30 hors support depuis le 2025-06-28", txt)
        self.assertNotIn("kube-system|node-exporter", txt)   # namespaces de la plateforme : accès à l'hôte attendu

    def test_rapport(self):
        p = self.pages
        self.assertIn("Clusters non lus au dernier passage", p["clusters"])
        self.assertIn("ocp-hs", p["clusters"])
        self.assertIn("conteneur privilégié", p["clusters"])
        self.assertIn("OpenShift 4.16.21", p["clusters?onglet=clusters"])
        self.assertIn("hors support", p["clusters?onglet=clusters"])
        self.assertIn("app1.exemple.test", p["clusters?onglet=noeuds"])
        self.assertIn("Prometheus pas prêt", p["clusters?onglet=operateurs"])
        self.assertIn("non rattaché", p["clusters?onglet=namespaces"])
        self.assertIn("batch-latest", p["clusters?onglet=charges"])
        self.assertIn("appdemo/front", p["clusters?onglet=images"])
        self.assertIn("front-appdemo-prod.apps.ocp.exemple.test", p["clusters?onglet=exposition"])
        self.assertIn("thin-csi", p["clusters?onglet=stockage"])
        self.assertIn("cluster-admin", p["clusters?onglet=droits"])
        self.assertIn("Clusters et namespaces à traiter", p["accueil"])
        # Périmètre APPDEMO / prod : ses namespaces, pas ceux des autres applications
        scoped = p["clusters?onglet=namespaces&app=APPDEMO&pf=prod"]
        self.assertIn("appdemo-prod", scoped)
        self.assertNotIn("kube-system", scoped)
        # Serveurs non collectés : un cluster en échec n'y figure pas
        self.assertNotIn("ocp-hs", p["alertes"])

    def test_lot(self):
        """Un lot du collecteur se lit comme un magasin."""
        d = tempfile.mkdtemp(prefix="cmdbkl")
        try:
            store = os.path.join(d, "store")
            write_k8s(store)
            lot = os.path.join(d, "CLUSTERS__k8s__%s.tar.gz" % RID)
            with tarfile.open(lot, "w:gz") as tf:
                for root, _dirs, files in os.walk(store):
                    for f in files:
                        if f != "latest.json.gz":
                            full = os.path.join(root, f)
                            tf.add(full, os.path.relpath(full, store))
            out = os.path.join(d, "b")
            log = subprocess.check_output([sys.executable, os.path.join(TOOLS, "cmdb_build.py"), "--lot", lot, "--out", out, "--no-report",
                                           "--no-dossiers", "--app", "APPDEMO"], stderr=subprocess.STDOUT).decode("utf-8")
            db = sqlite3.connect(os.path.join(out, "cmdb.sqlite"))
            self.assertEqual(sorted(db.execute("SELECT cluster, namespace FROM k8s_namespaces").fetchall()),
                             [("k8s-test", "appdemo-prod"), ("k8s-test", "appdemo-rec"), ("ocp-test", "appdemo-prod"), ("ocp-test", "appdemo-rec")])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM k8s_clusters").fetchone()[0], 0)   # --app APPDEMO : clusters hors périmètre
            db.close()
            self.assertIn("Clusters", log)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
