from playwright.sync_api import sync_playwright
from pathlib import Path
import os,json
with sync_playwright() as p:
 b=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox','--disable-dev-shm-usage','--single-process'])
 page=b.new_page(viewport={'width':1440,'height':1060},accept_downloads=True)
 errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
 page.goto(Path('PS06_Graphite_Dashboard.html').resolve().as_uri())
 page.get_by_role('heading',name='Firmware Intelligence',exact=True).wait_for()
 assert page.locator('.app.graphite').count()==1
 page.screenshot(path='screenshots/graphite_final.png',full_page=True)
 page.get_by_role('button',name='Data & integration',exact=True).click()
 page.get_by_label('Import assessment JSON').set_input_files('demo_files/DEMO_FILE_01_assessment.json')
 page.get_by_role('heading',name='Firmware Intelligence',exact=True).wait_for()
 assert page.locator('.metrics-grid .metric-num').all_text_contents()==['4','4','2','1']
 page.screenshot(path='screenshots/file_demo.png',full_page=True)
 page.get_by_role('button',name='Vulnerabilities',exact=True).click()
 page.get_by_label('Severity',exact=True).select_option('Critical')
 assert page.locator('tbody tr').count()==1
 page.locator('tbody tr').first.click()
 page.get_by_role('dialog',name='Finding evidence').wait_for()
 page.screenshot(path='screenshots/evidence.png')
 page.get_by_role('button',name='Close evidence').click()
 page.get_by_role('button',name='ML intelligence',exact=True).click()
 assert page.get_by_text('Unavailable',exact=True).count()>=1
 page.screenshot(path='screenshots/file_demo_ml.png',full_page=True)
 page.get_by_role('button',name='Reports',exact=True).click()
 with page.expect_download() as d: page.get_by_role('button',name='Download',exact=True).click()
 assert d.value.suggested_filename=='DEMO_FILE_01_risk_report.json'
 r=json.loads(Path(d.value.path()).read_text());assert r['data_type']=='synthetic' and len(r['findings'])==4
 page.get_by_role('button',name='Data & integration',exact=True).click()
 page.get_by_label('Import assessment JSON').set_input_files({'name':'invalid.json','mimeType':'application/json','buffer':b'{"data_type":"authorized"}'})
 page.get_by_text('Import rejected:',exact=False).wait_for()
 page.get_by_role('button',name='Customize dashboard',exact=True).first.click();page.get_by_role('button',name='Executive Light',exact=True).click();page.get_by_role('button',name='Done').click();assert page.locator('.app.executive').count()==1
 page.reload();assert page.locator('.app.executive').count()==1
 page.get_by_role('button',name='Customize dashboard',exact=True).first.click();page.get_by_role('button',name='Reset').click();page.get_by_role('button',name='Done').click();assert page.locator('.app.graphite').count()==1
 page.set_viewport_size({'width':390,'height':844});page.get_by_role('button',name='Open menu').click();page.get_by_role('button',name='Overview',exact=True).click();page.wait_for_timeout(350)
 assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
 assert not errors,errors
 print('Browser checks passed: Graphite default/reset; JSON import; counts; severity filter; evidence; ML abstention; export; bad report rejection; theme persistence; responsive mobile; no page errors.')
 b.close()
