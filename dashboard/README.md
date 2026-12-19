# Dashboard

Open `dashboard/index.html` by double-clicking it. It works offline (React and D3 are in `lib/`).

It shows the data in `report/risk.js`. Create that file first, in this order:

    python merge.py
    python cbom\make_cbom.py
    python cbom\risk.py

Then reload the page in your browser.
