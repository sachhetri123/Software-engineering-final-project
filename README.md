# AI-Assisted Security Alert Triage

Recreated local course-demo prototype based on the uploaded COSC-3506-F02 presentation and report.

## Run on Windows
1. Extract the ZIP.
2. Open PowerShell in the `soc-triage` folder.
3. Install: `py -m pip install -r requirements.txt`
4. Start: `py app.py`
5. Keep PowerShell open and visit http://127.0.0.1:8765.
6. Click **Load 1,000 demo alerts**.

Press Ctrl+C to stop. The app creates `triage.db` locally.

## Documented parameters implemented
- Python standard-library HTTP server, HTML/JavaScript dashboard, SQLite.
- Random Forest: 80 trees, maximum depth 9, minimum 5 samples per leaf.
- Six numeric fields: duration, src_bytes, dst_bytes, count, same_srv_rate, serror_rate.
- Synthetic training: 2,200 rows, seed 19; evaluation: 600 rows, seed 255.
- Upload limits: 10,000 rows and 4 MB.
- Fixed-rule baseline: count >= 140 and serror_rate >= 0.55.
- Verdicts: Confirmed, Unconfirmed, Needs review.
- SQLite tables: batches, alerts, feedback.

## CSV columns
`duration,src_bytes,dst_bytes,count,same_srv_rate,serror_rate`

## Reproduction note
This is a fresh recreation from the submitted presentation and report, not the recovered original source archive. It follows the documented architecture and settings, but generated rows, alert IDs, scores, and fresh evaluation metrics may differ from the original screenshots and recorded results. The submitted report records 89.2% attack recall (149/167) and 19 false alarms for Random Forest, versus 25.7% (43/167) and 3 false alarms for fixed rules. The app's newly generated metrics should not be represented as those original results.

All traffic records are synthetic and for classroom demonstration only.
