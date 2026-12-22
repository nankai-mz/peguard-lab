"""Recompute calibration, then exercise CLI and Qt with harmless development files."""
import csv,json,os,sys,subprocess,tempfile,time,hashlib
from pathlib import Path
from unittest.mock import patch
import numpy as np
from sklearn.metrics import roc_auc_score
from peguard.ai import EmberModel
from peguard.training import calibrate_threshold, chronological_indices
from peguard.scanner import Scanner

root=Path(__file__).resolve().parents[1]
out=root/'results/ember-20261217'
model_path=root/'models/ember-pe.txt'
v=out/'vectors'
meta=json.loads(model_path.with_suffix('.txt.json').read_bytes())
ai=EmberModel(model_path)
def check(ok,why):
    if not ok:
        raise ValueError(why)
index=v/'index.csv'
check(hashlib.sha256(index.read_bytes()).hexdigest()==meta['split_index_sha256'],'split index')
X=np.memmap(v/'X_train.dat',mode='r',dtype='float32').reshape(-1,2568)
y=np.fromfile(v/'y_train.dat',dtype='int32')
fit,stop,cal=chronological_indices(index,X,y)
ids=list(csv.DictReader(index.open()))
arches=np.array([e['arch'] for e in ids])
exclude=set((out/'exclude-sha256.txt').read_text().split())
check(all(e['sha256'] in exclude for e in ids),'exclusions')
audit={}
for name,idx in [('early_stop',stop),('calibration',cal)]:
    s=ai.model.predict(X[idx],num_threads=4)
    if name=='calibration':
        check(calibrate_threshold(s[y[idx]==0],meta['target_fpr'])==ai.threshold,'reloaded threshold')
    audit[name]={}
    for arch in ('all','Win32','Win64'):
        mask=arches[idx]==arch if arch!='all' else np.ones(len(idx),dtype=bool)
        actual=y[idx][mask]
        pred=s[mask]>=ai.threshold
        audit[name][arch]=dict(auc=float(roc_auc_score(actual,s[mask])),
            tp=int(sum(pred & (actual==1))),fp=int(sum(pred & (actual==0))),
            tn=int(sum(~pred & (actual==0))),fn=int(sum(~pred & (actual==1))))
check(audit['calibration']['all']['tp']==meta['calibration_tp'] and audit['calibration']['all']['fp']==meta['calibration_fp'],'metrics')
print(audit,flush=True)
dev=list(csv.DictReader((root/'results/course-rules-2026-11-30/public-yara-smoke/reference-manifest.csv').open()))
scanner=Scanner(ai_model=ai)
rows=list(scanner.scan_many([Path(x['path']) for x in dev],workers=2))
check(len(rows)==54 and all(x.sha256==e['sha256'] and x.ai_status=='scored' and x.status=='scanned' for x,e in zip(rows,dev)),'dev files')
audit['development']=dict(scored=len(rows),alerts=sum(x.verdict!='no_detection' for x in rows))
os.environ['QT_QPA_PLATFORM']='offscreen'
from peguard.ui.app import MainWindow
from PySide6.QtWidgets import QApplication
app=QApplication.instance() or QApplication([])
patch('peguard.ui.app.QMessageBox.information').start()
for kind in ('critical','warning'):
    patch('peguard.ui.app.QMessageBox.'+kind,side_effect=RuntimeError('unexpected UI '+kind)).start()
with tempfile.TemporaryDirectory() as td:
    tmp=Path(td)
    path=Path(dev[0]['path'])
    cli=tmp/'cli.jsonl'
    subprocess.run([sys.executable,'-m','peguard','scan',path,'--ai-model',model_path,'--output',cli],check=True)
    window=MainWindow(storage_dir=tmp/'state')
    window.chk_yara.setChecked(False)
    window.chk_fuzzy.setChecked(False)
    window.chk_ai.setChecked(True)
    window.path_edit.setText(str(path))
    window._refresh_engine_status()
    check(window.engine_readiness['ai'],window.lbl_ai_status.text())
    window._toggle_scan()
    worker=window.scan_worker
    deadline=time.monotonic()+90
    while worker.isRunning() and time.monotonic()<deadline:
        app.processEvents()
        time.sleep(.01)
    check(not worker.isRunning(),'UI timeout')
    app.processEvents()
    gui=tmp/'gui.jsonl'
    with patch('peguard.ui.app.QFileDialog.getSaveFileName',return_value=(str(gui),'')):
        window._export_results()
    raw=[json.loads(p.read_text(encoding='utf-8-sig')) for p in (cli,gui)]
    for r in raw:
        check(r['ai_status']=='scored' and r['ai_score']==rows[0].ai_score and r['verdict']==rows[0].verdict and r['sha256']==dev[0]['sha256'],'cli/gui parity')
    audit['gui_cli']={k:raw[0][k] for k in ['sha256','ai_score','ai_status','verdict']}
    window.close()
print(audit['development'],audit['gui_cli'])
(out/'integration.json').write_text(json.dumps(audit,indent=2))

