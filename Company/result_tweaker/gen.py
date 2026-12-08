import json, math

NAMES = ["critical_count","high_count","medium_count","low_count","exploitable_count",
 "exposed_count","fixable_count","vulnerable_dependencies","direct_dependencies",
 "transitive_dependencies","unpatched_dependencies","dependency_impact","secret_count",
 "production_secret_count","high_risk_secret_count","remediated_secret_count",
 "policy_pass_count","policy_fail_count","mandatory_fail_count",
 "branch_protection_failures","ci_security_failures"]

# ---- plaintext reference of the provider's formulas (same constants as schema.h) ----
def ref(scans):
    f = dict(zip(NAMES, scans[-1]))
    vrisk = 10*f["critical_count"]+6*f["high_count"]+3*f["medium_count"]+f["low_count"]
    vadj = vrisk+0.5*f["exposed_count"]+5*f["exploitable_count"]+0.03*f["critical_count"]*f["exposed_count"]
    drisk = 3*f["direct_dependencies"]+2*f["transitive_dependencies"]+5*f["unpatched_dependencies"]
    dadj = drisk+5*f["dependency_impact"]*f["unpatched_dependencies"]
    tot = f["policy_pass_count"]+f["policy_fail_count"]
    comp = f["policy_pass_count"]/tot
    pen = min(max((1.0*f["mandatory_fail_count"]+0.4*(f["policy_fail_count"]-f["mandatory_fail_count"]))/tot,0),1)
    srisk = (f["secret_count"]-f["remediated_secret_count"])+3*f["production_secret_count"]+8*f["high_risk_secret_count"]
    def tw(d):
        return (10*d["critical_count"]+6*d["high_count"]+3*d["medium_count"]+d["low_count"]
          +0.5*d["exposed_count"]+5*d["exploitable_count"]+3*d["direct_dependencies"]+2*d["transitive_dependencies"]
          +5*d["unpatched_dependencies"]+d["policy_fail_count"]+3*d["mandatory_fail_count"]
          +3*d["branch_protection_failures"]+0.5*d["ci_security_failures"]
          +(d["secret_count"]-d["remediated_secret_count"])+3*d["production_secret_count"]+8*d["high_risk_secret_count"])
    series = [tw(dict(zip(NAMES,s))) for s in scans]
    slope = (-3*series[0]-series[1]+series[2]+3*series[3])/10
    eps = (0.05*500)**2
    tneg = 0.5*(slope+math.sqrt(slope**2+eps))
    cross = 0.002*vrisk*drisk + 0.1*vrisk*pen + 0.01*srisk*tneg
    rc = 50*((1-comp)+pen)
    rt = 0.5*tneg
    rtot = vadj+dadj+rc+srisk+cross+rt
    score = 100*(1-min(max(rtot/5000,0),1))
    return dict(V_risk=vrisk,V_adj=vadj,D_risk=drisk,D_adj=dadj,C_compliance=comp,C_penalty=pen,
                S_risk=srisk,slope=slope,T_negative=tneg,R_cross=cross,R_C=rc,R_T=rt,R_total=rtot,Score=score,
                policy_total=tot)

def write(name, label, scans):
    doc = {"schema_version":1,"suite_version":"1.0.0","repo":label,"history_order":"oldest_to_newest","scans":[]}
    for i,v in enumerate(scans):
        doc["scans"].append({"schema_version":1,"suite_version":"1.0.0","repo":label,
            "commit":"HISTORICAL" if i<3 else "synthetic-%s"%name,
            "feature_order":NAMES,"vector":v,"features":dict(zip(NAMES,v))})
    json.dump(doc, open(name+".json","w"), indent=2)
    r = ref(scans)
    print(name, {k:round(x,2) for k,x in r.items()})

#          crit high med low expl expo fix vdep dir trans unp imp  sec prod hi rem pass fail mand br ci
low = [
 [ 2,  6, 14,  9, 0,  4, 18, 4, 8, 12, 0, 0.0,  3, 0, 0, 3, 10, 2, 0, 0, 2],
 [ 1,  4, 11,  8, 0,  3, 14, 3, 8, 12, 0, 0.0,  2, 0, 0, 2, 11, 1, 0, 0, 1],
 [ 0,  2,  8,  7, 0,  2, 10, 2, 8, 12, 0, 0.0,  1, 0, 0, 1, 12, 0, 0, 0, 0],
 [ 0,  0,  4,  6, 0,  0,  8, 0, 8, 12, 0, 0.0,  0, 0, 0, 0, 12, 0, 0, 0, 0],
]
high = [
 [ 52, 132, 180, 16,  6, 226, 100,  80, 25, 100, 13, 0.85,  60, 24,  9,  2, 1, 11, 7, 4, 36],
 [ 55, 139, 188, 17,  7, 234, 104,  83, 25, 100, 14, 0.90,  64, 26, 10,  2, 1, 11, 8, 4, 38],
 [ 58, 145, 194, 18,  7, 242, 108,  86, 25, 100, 14, 0.90,  67, 28, 11,  2, 0, 12, 8, 5, 40],
 [ 60, 150, 200, 20,  8, 250, 112,  90, 25, 100, 15, 0.95,  70, 30, 12,  2, 0, 12, 9, 5, 42],
]
write("../results/historical_scans/synthetic_low_risk","example/secure-app",low)
write("../results/historical_scans/synthetic_extreme_risk","example/legacy-app",high)