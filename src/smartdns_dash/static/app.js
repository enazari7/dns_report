/* Smart DNS dashboard - vanilla JS, no build step.
 *
 * One SSE connection carries the live feed, the unproxied panel and the status
 * header. Everything else is a fetch on demand.
 *
 * Language: static labels come from the STR catalog below and are applied to
 * [data-i18n] attributes. Text the server generates (guard warnings, lookup
 * verdicts) arrives as {en, fa} objects, so switching language is instant and
 * needs no refetch.
 */
'use strict';

const B = document.body;
const LOCAL_IP = B.dataset.localIp || '127.0.0.1';
let PEER_NAME = B.dataset.peerName || 'peer';      // Settings may give it another
const ROLE = B.dataset.role || 'operator';
/* Two accounts change nothing: the viewer, and support, that also sees user
   names and Logs. */
const READONLY = ROLE !== 'operator';
const SEES_LOGS = ROLE !== 'viewer';
/* On every button that changes something. A courtesy to the read-only account:
   the server refuses regardless. */
const WRITES = 'data-writes' + (READONLY ? ' disabled' : '');
const PROBE_ENABLED = B.dataset.probe === '1';
const HISTORY_ENABLED = B.dataset.history === '1';
const ALERTS_ENABLED = B.dataset.alerts === '1';

const APP_SRC = document.currentScript.src;         // carries ?v=<version>
const PAGE_VERSION = new URL(APP_SRC, location.href).searchParams.get('v') || '';

const $ = (id) => document.getElementById(id);

/* ================= language ================= */

const STR = {
  'app.newVersion': ['A new version was installed — reload the page', 'نسخهٔ تازه‌ای نصب شد — صفحه را دوباره بارگذاری کنید'],
  'app.reload':   ['Reload', 'بارگذاری دوباره'],
  'hdr.stream':        ['event stream', 'جریان رویدادها'],
  'hdr.events':        ['open alerts', 'هشدارهای باز'],
  'hdr.theme':         ['Toggle theme', 'تغییر تم'],
  'hdr.signout':       ['Sign out', 'خروج'],

  'tab.overview': ['Overview', 'نمای کلی'],
  'tab.debug':   ['A client, live', 'یک کلاینت، زنده'],
  'tab.debugUser': ['A user, live', 'یک کاربر، زنده'],
  'tab.feed':    ['Live', 'زنده'],
  'tab.allow':   ['Domain list', 'لیست دامنه‌ها'],
  'tab.lookup':  ['A name', 'یک نام'],
  'tab.peer':    ['Compare servers', 'مقایسهٔ دو سرور'],
  'tab.backups': ['Backups', 'پشتیبان‌ها'],
  'tab.ports':   ['Blocked ports', 'پورت‌های بسته'],
  'tab.health':  ['Health', 'سلامت'],
  'tab.logs':    ['Logs', 'لاگ‌ها'],
  'tab.service-logs': ['Service logs', 'لاگ سرویس‌ها'],
  'tab.settings': ['This server', 'این سرور'],
  'tab.users':   ['Users and API', 'کاربران و API'],
  'tab.systems': ['Other systems', 'سیستم‌های دیگر'],
  'tab.pair':    ['The other server', 'سرور دیگر'],
  'tab.alerts':  ['Alerts', 'هشدارها'],
  'tab.groupset': ['Groups', 'گروه‌ها'],
  'grp.settings': ['Settings', 'تنظیمات'],
  'tab.traffic': ['By client', 'به تفکیک کلاینت'],
  'tab.trafficUser': ['By user', 'به تفکیک کاربر'],
  'tab.events':  ['Problems', 'مشکلات'],
  'tab.audit':   ['Changes', 'تغییرات'],
  'grp.traffic': ['Traffic', 'ترافیک'],
  'grp.domains': ['Domains', 'دامنه‌ها'],
  'grp.investigate': ['Investigate', 'بررسی'],
  'grp.history': ['History', 'تاریخچه'],
  'grp.tools':   ['Tools', 'ابزارها'],

  'word.yes': ['yes', 'بله'],
  'word.no':  ['no', 'نه'],
  'btn.reload': ['Reload', 'بارگذاری مجدد'],

  'col.time':        ['time', 'زمان'],
  'col.log':         ['log', 'لاگ'],
  'col.client':      ['client', 'کلاینت'],
  'col.user':        ['user', 'کاربر'],
  'col.sni':         ['Site', 'سایت'],
  'col.origin':      ['origin', 'مقصد'],
  'col.fromOrigin':  ['from origin', 'از مقصد'],
  'col.toOrigin':    ['to origin', 'به مقصد'],
  'col.fromOriginT': ['bytes from the origin toward the client',
                      'بایت از مقصد به سمت کلاینت'],
  'col.toOriginT':   ['bytes from the client toward the origin',
                      'بایت از کلاینت به سمت مقصد'],
  'col.sec':         ['sec', 'ثانیه'],
  'col.firstSeen':   ['first seen', 'اولین مشاهده'],
  'col.name':        ['name', 'نام'],
  'col.qty':         ['qty', 'تعداد'],
  'col.types':       ['types', 'نوع'],
  'col.suffix':      ['suffix', 'پسوند'],
  'col.comment':     ['comment', 'توضیح'],
  'col.when':        ['when', 'چه زمانی'],
  'col.action':      ['action', 'عملیات'],
  'col.target':      ['target', 'هدف'],
  'col.result':      ['result', 'نتیجه'],
  'col.backup':      ['backup', 'پشتیبان'],
  'col.backupFile':  ['backup', 'فایل پشتیبان'],
  'col.size':        ['size', 'حجم'],
  'col.dest':        ['destination', 'مقصد'],
  'col.port':        ['port', 'پورت'],
  'col.unans':       ['unanswered', 'بی‌پاسخ'],
  'col.ans':         ['answered', 'پاسخ‌داده'],
  'col.reading':     ['reading', 'تفسیر'],
  'col.conns':       ['conns', 'اتصال'],
  'col.problems':    ['problems', 'مشکل'],
  'col.bytes':       ['data volume', 'حجم داده'],
  'col.severity':    ['severity', 'شدت'],
  'col.started':     ['started', 'شروع'],
  'col.duration':    ['duration', 'مدت'],
  'col.subject':     ['subject', 'موضوع'],
  'col.detail':      ['detail', 'جزئیات'],
  'col.outcome':     ['outcome', 'نتیجه'],
  'col.who':         ['who', 'چه کسی'],
  'col.lastSeen':    ['last seen', 'آخرین مشاهده'],
  'col.times':       ['times', 'تعداد'],
  'col.listed':      ['listed', 'در لیست'],

  'role.viewer':     ['viewer', 'فقط مشاهده'],
  'role.support':    ['support', 'پشتیبانی'],
  'role.supportHint': ['This account sees every place, the user names and Logs too, and changes nothing.',
                       'این حساب همه‌جا را می‌بیند، نام کاربرها و لاگ‌ها را هم، و نمی‌تواند چیزی را عوض کند.'],
  'role.viewerHint': ['This account sees every place except Logs, and changes nothing.',
                      'این حساب همه‌جا را جز لاگ‌ها می‌بیند و نمی‌تواند چیزی را عوض کند.'],

  'probe.run':       ['Test first', 'اول تست کن'],
  'probe.running':   ['testing from this server…', 'در حال تست از این سرور…'],
  'probe.disabled':  ['The active probe is disabled in config.ini.',
                      'تست فعال در config.ini غیرفعال است.'],
  'probe.resolved':  ['resolved to', 'حل شد به'],
  'probe.tls':       ['TLS on 443', 'TLS روی ۴۴۳'],
  'probe.http':      ['HTTP on 80', 'HTTP روی ۸۰'],
  'probe.otherPorts':['other open ports', 'پورت‌های باز دیگر'],
  'probe.none':      ['none', 'هیچ'],
  'probe.alreadyListed': ['This name is already covered by %s.',
                          'این نام از قبل توسط %s پوشش داده شده است.'],

  'groups.help': [
    'A group is a comment marker inside domains.txt, so the file stays the ' +
    'single source of truth. Switching a group off comments out every line in ' +
    'it through the same guarded flow as a single domain — the fast way back ' +
    'out when a whole game got worse after a change.',
    'گروه یک نشانه در توضیحات خودِ domains.txt است، پس همان فایل تنها مرجع ' +
    'باقی می‌ماند. خاموش‌کردن یک گروه همه‌ی خطوط آن را از همان مسیر محافظت‌شده‌ی ' +
    'یک دامنه‌ی تنها کامنت می‌کند — راه سریع برگشت وقتی یک بازی کامل بعد از یک ' +
    'تغییر بدتر شده است.'],
  'groups.off':      ['off', 'خاموش'],
  /* 1.12.0: activate again, rename or merge, undo, suggestions */
  'act.title':    ['The list is not in effect everywhere.', 'لیست همه‌جا در حال کار نیست.'],
  'act.open':     ['Activate again…', 'فعال‌سازی دوباره…'],
  'act.go':       ['Activate again', 'فعال‌سازی دوباره'],
  'act.does':     ['The list itself is not changed. A backup of it is still made in <code>%b</code>.', 'خود لیست تغییر نمی‌کند. با این حال یک پشتیبان از آن در <code>%b</code> گرفته می‌شود.'],
  'act.running':  ['The script runs, then the services are restarted. This can take a few minutes…', 'اسکریپت اجرا می‌شود و بعد سرویس‌ها ری‌استارت می‌شوند. ممکن است چند دقیقه طول بکشد…'],
  'act.done':     ['Activated.', 'فعال شد.'],
  'act.failed':   ['Not activated everywhere.', 'همه‌جا فعال نشد.'],
  'dl.rename':    ['Rename or merge…', 'تغییر نام یا ادغام…'],
  'dl.renameTo':  ['New name', 'نام تازه'],
  'dl.renameGo':  ['Preview', 'پیش‌نمایش'],
  'dl.renameEnd': ['Cancel', 'انصراف'],
  'dl.renameHint': ['Type a new name, or that of another group to make one group of the two.', 'یک نام تازه بنویس، یا نام گروه دیگری را تا دو گروه یکی شوند.'],
  'dl.renameSame': ['That is its name already.', 'نامش همین حالا همین است.'],
  'dl.renameMerge': ['%g is there already: this makes one group of the two, %a + %b names.', '%g از قبل هست: این کار دو گروه را یکی می‌کند، %a + %b نام.'],
  'dl.suggest':   ['Suggest groups', 'پیشنهاد گروه'],
  'dl.suggestEnd': ['Close the suggestions', 'بستن پیشنهادها'],
  'dl.suggestWait': ['Looking through the list…', 'در حال نگاه کردن به لیست…'],
  'dl.suggestHow': ['From this list alone; nothing is asked from anywhere. Nothing moves until you tick names and confirm the preview.', 'فقط از روی همین لیست؛ از هیچ‌جا چیزی پرسیده نمی‌شود. تا نام‌ها را علامت نزنی و پیش‌نمایش را تأیید نکنی، چیزی جابه‌جا نمی‌شود.'],
  'dl.suggestNone': ['Nothing in the list says clearly enough where these names belong.', 'چیزی در لیست به‌اندازهٔ کافی روشن نمی‌گوید این نام‌ها کجا جا دارند.'],
  'dl.suggestRest': ['Without a clear hint: %n.', 'بدون نشانهٔ روشن: %n.'],
  'dl.suggestShared': ['On hosts that many services share, so never suggested: %n.', 'روی میزبان‌های مشترک بین سرویس‌ها، پس هرگز پیشنهاد نمی‌شود: %n.'],
  'dl.suggestTo': ['Into %g', 'به گروه %g'],
  'dl.suggestGo': ['Preview moving %n…', 'پیش‌نمایش جابه‌جایی %n…'],
  'dl.suggestGo0': ['Tick names to move them', 'نام‌ها را برای جابه‌جایی علامت بزن'],
  'un.title':     ['Last change', 'آخرین تغییر'],
  'un.by':        ['by %u', 'توسط %u'],
  'un.both':      ['on both servers', 'روی هر دو سرور'],
  'un.of':        ['%a: %w', '%a: %w'],
  'un.diff':      ['What it changed', 'چه چیزی را تغییر داد'],
  'un.go':        ['Undo…', 'برگرداندن…'],
  'un.no':        ['It cannot be undone:', 'نمی‌شود آن را برگرداند:'],
  'un.backups':   ['Open Backups', 'باز کردن پشتیبان‌ها'],
  'groups.none':     ['No groups defined yet.', 'هنوز گروهی تعریف نشده است.'],
  'groups.enableOne':['Enable', 'فعال کن'],

  /* 1.10.4: the list in its groups, files, a backup now */
  'dl.view':      ['How the list is shown', 'شکل نمایش لیست'],
  'dl.byGroup':   ['Groups', 'گروه‌ها'],
  'dl.flat':      ['Flat list', 'لیست ساده'],
  'dl.group':     ['group', 'گروه'],
  'dl.findPh':    ['Find name, group or comment', 'جستجوی نام، گروه یا توضیح'],
  'dl.none':      ['No group', 'بدون گروه'],
  'dl.noneHint':  ['These names are in no group yet.', 'این نام‌ها هنوز در گروهی نیستند.'],
  'dl.says':      ['Groups: %g', 'گروه‌ها: %g'],
  'dl.saysNone':  ['without a group: %n', 'بدون گروه: %n'],
  'dl.found':     ['%n of %a names', '%n از %a نام'],
  'dl.offOnly':   ['Only switched off (%n)', 'فقط خاموش‌ها (%n)'],
  'dl.someOff':   ['%n off', '%n خاموش'],
  'dl.openAll':   ['Open all', 'باز کردن همه'],
  'dl.closeAll':  ['Close all', 'بستن همه'],
  'dl.line':      ['line %n of the file', 'خط %n فایل'],
  'dl.turnOff':   ['Turn the group off…', 'خاموش کردن گروه…'],
  'dl.turnOn':    ['Turn the group on…', 'روشن کردن گروه…'],
  'dl.stored':    ['in the file: %n', 'در فایل: %n'],
  'dl.addGroup':  ['Group', 'گروه'],
  'dl.addNone':   ['Without a group', 'بدون گروه'],
  'dl.addNew':    ['New group…', 'گروه تازه…'],
  'dl.addNewPh':  ['name of the new group', 'نام گروه تازه'],
  'dl.addNewHint': ['Letters, digits, dot, dash or underscore; a space becomes a dash', 'حرف انگلیسی، رقم، نقطه، خط تیره یا زیرخط؛ فاصله به خط تیره تبدیل می‌شود'],
  'dl.addHere':   ['Add here…', 'افزودن به این گروه…'],
  'dl.pick':      ['Move names…', 'جابه‌جایی نام‌ها…'],
  'dl.pickEnd':   ['Stop choosing', 'پایان انتخاب'],
  'dl.pickHint':  ['Tick the names, here or in any group, then choose where they go.', 'نام‌ها را در هر گروهی علامت بزن، بعد مقصد را انتخاب کن.'],
  'dl.picked':    ['%n chosen', '%n انتخاب شده'],
  'dl.pickNone':  ['Clear the choice', 'پاک کردن انتخاب'],
  'dl.pickAll':   ['Choose all (%n)', 'انتخاب همه (%n)'],
  'dl.moveTo':    ['Move to', 'انتقال به'],
  'dl.moveWhere': ['choose a group…', 'انتخاب گروه…'],
  'dl.moveOut':   ['No group (take them out)', 'بدون گروه (بیرون آوردن)'],
  'dl.moveGo':    ['Preview the move', 'پیش‌نمایش انتقال'],
  'dl.copies':    ['Export and backup', 'خروجی و پشتیبان'],
  'dl.exportFile': ['domains.txt as it is', 'خود فایل domains.txt'],
  'dl.exportNames': ['Active names only', 'فقط نام‌های فعال'],
  'dl.exportGroup': ['Export its active names', 'خروجی نام‌های فعالش'],
  'dl.saved':     ['Saved as %n', 'ذخیره شد: %n'],
  'dl.backupNow': ['Back up now', 'پشتیبان بگیر'],
  'dl.backupPh':  ['Note for the backup (optional)', 'یادداشت پشتیبان (اختیاری)'],
  'dl.backedUp':  ['Backup made:', 'پشتیبان گرفته شد:'],
  'bk.manual':    ['manual', 'دستی'],
  'bk.get':       ['Download', 'دانلود'],
  'au.supportExport': ['CSV for support', 'خروجی CSV برای پشتیبانی'],
  'au.destHide':  ['Hide a known destination', 'پنهان کردن مقصد همیشه‌خراب'],
  'au.destShow':  ['Show a hidden destination again', 'نمایش دوبارهٔ مقصد پنهان'],
  'au.export':    ['Export the domain list', 'خروجی از لیست دامنه‌ها'],
  'au.bkMake':    ['Make a backup', 'گرفتن پشتیبان'],
  'au.bkGet':     ['Download a backup', 'دانلود پشتیبان'],
  'as.wholeFile': ['the whole file, %s', 'کل فایل، %s'],
  'as.names':     ['active names: %n', 'نام‌های فعال: %n'],

  'traffic.window':  ['Window', 'بازه'],
  'traffic.client':  ['Client IP', 'آی‌پی کلاینت'],
  'traffic.topUsers': ['Top users', 'پرمصرف‌ترین کاربران'],
  'traffic.chartTitle': ['Data volume over time', 'حجم داده در طول زمان'],
  'traffic.topClients': ['Top clients', 'پرمصرف‌ترین کلاینت‌ها'],
  'traffic.topSnis': ['Top destinations', 'پرمصرف‌ترین مقاصد'],
  'traffic.notAccounting': ['For diagnosis, not for accounting or billing: a total is of an address, not of a person.',
    'برای عیب‌یابی است، نه اکانتینگ یا صورت‌حساب: هر مجموع مال یک آدرس است، نه یک شخص.'],
  'traffic.help': ['These totals are keyed by IP address, and addresses change hands: a figure here describes an address over a window of time.',
    'این مجموع‌ها بر اساس آدرس آی‌پی هستند و آدرس‌ها دست‌به‌دست می‌شوند: عددی که اینجا می‌بینی یک آدرس را در یک بازهٔ زمانی توصیف می‌کند.'],
  'traffic.notAccountingUser': ['For diagnosis, not for accounting or billing.', 'برای عیب‌یابی است، نه اکانتینگ یا صورت‌حساب.'],
  'traffic.helpUser': ['A user\'s row adds up all the addresses that one had in this window, each only for the time it was theirs. What cannot be given to one user for certain is in a row of its own, and an address without a known user keeps its own row, so that the sum is always the same as by address.',
    'ردیف هر کاربر جمع همهٔ آدرس‌هایی است که در این بازه داشته، هر کدام فقط برای زمانی که مال او بوده است. چیزی که نتوان با قطعیت به یک کاربر داد یک ردیف جدا دارد و آدرسِ بدون کاربرِ شناخته‌شده ردیف خودش را نگه می‌دارد؛ پس جمع کل همیشه با حالت آی‌پی برابر است.'],
  'win.h3': ['3h', '۳ ساعت'],
  'win.h1': ['1h', '۱ ساعت'],
  'win.h6': ['6h', '۶ ساعت'],
  'win.h24': ['24h', '۲۴ ساعت'],
  'win.d7': ['7d', '۷ روز'],
  'win.d14': ['14d', '۱۴ روز'],
  'traffic.summary': ['%c connections, %p problems (%r)',
                      '%c اتصال، %p مشکل (%r)'],
  'traffic.unused': [' · besides them %n that were opened and never used',
                     ' · جدا از این‌ها %n اتصال که باز شد و استفاده نشد'],
  'traffic.unusedSince': [' (before %d they count as problems)',
                          ' (پیش از %d جزو مشکل‌ها شمرده شده‌اند)'],
  'traffic.empty':   ['No traffic recorded in this window yet.',
                      'در این بازه هنوز ترافیکی ثبت نشده است.'],
  'traffic.historyOff': [
    'History is disabled in config.ini, so there is nothing to chart. Set ' +
    '[history] enabled = true to collect it.',
    'تاریخچه در config.ini غیرفعال است، پس چیزی برای نمودار نیست. برای جمع‌آوری ' +
    '[history] enabled = true را تنظیم کن.'],
  'traffic.fromOrigin': ['from origin', 'از مقصد'],
  'traffic.toOrigin':   ['to origin', 'به مقصد'],

  'events.help': [
    'A condition that stays true is one event with a duration, not one row per ' +
    'poll — so "when did this start?" has an answer. Events close themselves ' +
    'when the condition clears.',
    'شرطی که برقرار می‌ماند یک رویداد با یک مدت است، نه یک ردیف در هر بررسی — ' +
    'پس «این از کِی شروع شد؟» جواب دارد. رویدادها وقتی شرط برطرف شود خودشان ' +
    'بسته می‌شوند.'],
  'events.openTitle':   ['Open now', 'باز در این لحظه'],
  'events.historyTitle':['History', 'تاریخچه'],
  'sev.critical':  ['critical', 'بحرانی'],
  'sev.warning':   ['warning', 'هشدار'],
  'sev.info':      ['info', 'اطلاع'],
  'events.failures': ['Failed connections', 'اتصال‌های ناموفق'],
  'events.none':        ['Nothing wrong right now.', 'در این لحظه مشکلی نیست.'],
  'events.ack':         ['Acknowledge', 'تأیید دیدن'],
  'events.acked':       ['acknowledged', 'دیده شد'],
  'events.since':       ['for %d', 'به مدت %d'],
  'events.until':       ['until %t', 'تا %t'],
  'events.notifiers':   ['notifying via: %n', 'اطلاع‌رسانی از طریق: %n'],
  'events.inAppOnly':   ['in-app only', 'فقط داخل برنامه'],
  'events.disabled':    ['Alerting is disabled in config.ini.',
                         'هشداردهی در config.ini غیرفعال است.'],

  'audit.action':   ['Action', 'عملیات'],
  'audit.count':    ['%n entries', '%n مورد'],
  'audit.who':      ['Who', 'چه کسی'],
  'audit.help': [
    'Every attempt to change something, successful or not. A refusal is ' +
    'recorded too — who tried to add a bare root and was stopped is as ' +
    'interesting as what went through.',
    'هر تلاش برای تغییر، موفق یا ناموفق. رد شدن هم ثبت می‌شود — اینکه چه کسی ' +
    'تلاش کرد یک ریشه‌ی خالی اضافه کند و متوقف شد به‌اندازه‌ی آنچه انجام شد ' +
    'اهمیت دارد.'],
  'audit.registryTitle': ['Domains ever seen', 'دامنه‌هایی که تا حالا دیده شده'],
  'audit.registryHelp': [
    'The dnsdist ring buffer forgets; this does not. First-seen times here ' +
    'survive restarts, which is what makes "is this new?" answerable.',
    'حلقه‌ی dnsdist فراموش می‌کند؛ این نه. زمان اولین مشاهده اینجا از ری‌استارت ' +
    'جان سالم می‌برد، و همین است که به «آیا این جدید است؟» جواب می‌دهد.'],
  'audit.upstreamOnly': ['went directly only', 'فقط آن‌هایی که مستقیم رفتند'],
  'audit.historyOff': [
    'History is disabled, so nothing is being recorded.',
    'تاریخچه غیرفعال است، پس چیزی ثبت نمی‌شود.'],

  'mirror.both':    ['Apply to both servers', 'اعمال روی هر دو سرور'],
  'mirror.hint': [
    'One after the other: first the other server, and 3 minutes after its DNS answers again, this one. ' +
    'It takes about 4 minutes. If the first one fails, this one is left alone.',
    'یکی بعد از دیگری: اول سرور دیگر، و ۳ دقیقه بعد از اینکه DNS آن دوباره جواب داد، این سرور. ' +
    'حدود ۴ دقیقه طول می‌کشد. اگر اولی شکست بخورد، به این یکی دست نمی‌زند.'],
  'mirror.asking': ['Checking the other server…', 'در حال بررسی سرور دیگر…'],
  'mirror.notNow': ['Not possible on both servers now: %w', 'اعمال روی هر دو سرور الان ممکن نیست: %w'],
  'mirror.running': ['applying to both…', 'در حال اعمال روی هر دو…'],
  'mirror.peerOk':  ['the other server: applied', 'سرور دیگر: اعمال شد'],
  'mirror.peerFail':['the other server: failed', 'سرور دیگر: شکست خورد'],

  'dbg.clientIp':      ['Client IP', 'آی‌پی کلاینت'],
  'dbg.watch':         ['Watch', 'رصد کن'],
  'dbg.stop':          ['Stop watching', 'توقف رصد'],
  'dbg.recent':        ['Recent clients', 'کلاینت‌های اخیر'],
  'dbg.recentPh':      ['recent clients…', 'کلاینت‌های اخیر…'],
  'dbg.recentN':       ['%n connections', '%n اتصال'],
  'dbg.recentBad':     ['%n connections, %p failed', '%n اتصال، %p ناموفق'],
  'dbg.recentUsers': ['recent users…', 'کاربران اخیر…'],
  'dbg.proxiedTag':    ['proxied', 'پروکسی‌شده'],
  'dbg.unproxiedTag':  ['not proxied', 'پروکسی‌نشده'],
  'dbg.proxiedTitle':  ['Connections through us', 'اتصال‌هایی که از طریق ما رفتند'],
  'dbg.unproxiedTitle':['Names that went directly, not through us', 'نام‌هایی که مستقیم رفتند، نه از طریق ما'],
  'dbg.help': [
    'Left is what sniproxy actually routed. Right is what this client asked ' +
    'for that went <em>upstream</em> — those names are <strong>not</strong> ' +
    'proxied. The candidate you want is usually a name on the right that ' +
    'appears right when the game fails. Deciding which of them genuinely ' +
    'need proxying stays your call: most do not, and adding the wrong one ' +
    'breaks things.',
    'سمت راست آنچه sniproxy واقعاً مسیریابی کرده است. سمت چپ آن چیزی است که ' +
    'این کلاینت پرسیده و به <em>بالادست</em> رفته — آن نام‌ها ' +
    '<strong>پروکسی نمی‌شوند</strong>. کاندیدای مورد نظر معمولاً نامی است که ' +
    'دقیقاً همان لحظه‌ای که بازی خراب می‌شود آن سمت ظاهر می‌شود. تصمیم اینکه ' +
    'کدام‌شان واقعاً به پروکسی نیاز دارند با خودت است: بیشترشان ندارند، و ' +
    'اضافه‌کردن نام اشتباه چیزها را خراب می‌کند.'],
  'dbg.noProxied': [
    'no proxied connections from this client in the buffer',
    'هیچ اتصال پروکسی‌شده‌ای از این کلاینت در بافر نیست'],
  'dbg.noUnproxied': ['no name of this client went directly in the last minutes', 'در چند دقیقهٔ اخیر هیچ نامی از این کلاینت مستقیم نرفته'],
  'dbg.loading':  ['loading…', 'در حال بارگذاری…'],
  'dbg.notWatching': ['not watching', 'در حال رصد نیست'],
  'dbg.grepqFailed': ['grepq failed', 'اجرای grepq شکست خورد'],
  'dbg.summary': ['%u unproxied / %p answered locally, from %r ring rows',
                  '%u پروکسی‌نشده / %p پاسخ محلی، از %r ردیف حلقه'],
  'dbg.addBtn': ['Add…', 'اضافه…'],
  'dbg.listedTag': ['listed?', 'در لیست؟'],
  'dbg.listedTitle': ['on the list, but went directly: the running config may be old', 'در لیست هست ولی مستقیم رفته: شاید کانفیگ در حال اجرا قدیمی باشد'],
  'dbg.alsoProxied': ['proxied too', 'پروکسی هم شده'],
  'dbg.alsoProxiedT': ['also seen through us', 'از طریق ما هم دیده شده'],
  'dbg.noteFor': ['observed unproxied for', 'پروکسی‌نشده مشاهده شد برای'],

  'feed.client':   ['Client IP', 'آی‌پی کلاینت'],
  'who.field':     ['User or IP', 'کاربر یا آی‌پی'],
  'feed.noUser':   ['No user of exactly this name. Choose one from the list under the field.', 'کاربری با دقیقاً این نام نیست. از فهرست زیر کادر یکی را انتخاب کن.'],
  'feed.sni':      ['Site contains', 'سایت شامل'],
  'feed.problems': ['Problems only', 'فقط مشکل‌دارها'],
  'feed.pause':    ['Pause', 'توقف'],
  'feed.clear':    ['Clear', 'پاک کن'],
  'feed.help': [
    'Rows are flagged when the origin is <code>NONE</code> (sniproxy could ' +
    'not resolve or connect) or the SNI is empty (the client sent none — ' +
    'sniproxy has nothing to route on). <strong>from origin</strong> is the ' +
    '<code>tx</code> field and <strong>to origin</strong> is <code>rx</code>; ' +
    'if <code>ss -ti</code> ever shows the opposite, flip ' +
    '<code>TX_IS_FROM_ORIGIN</code> in <code>sniproxy_log.py</code>.',
    'ردیف‌ها وقتی علامت‌گذاری می‌شوند که مقصد <code>NONE</code> باشد ' +
    '(sniproxy نتوانسته نشانی را پیدا کند یا وصل شود) یا SNI خالی باشد (کلاینت ' +
    'چیزی نفرستاده — sniproxy مبنایی برای مسیریابی ندارد). ' +
    '<strong>از مقصد</strong> همان فیلد <code>tx</code> و ' +
    '<strong>به مقصد</strong> همان <code>rx</code> است؛ اگر ' +
    '<code>ss -ti</code> عکسش را نشان داد، مقدار ' +
    '<code>TX_IS_FROM_ORIGIN</code> را در <code>sniproxy_log.py</code> برگردان.'],
  'feed.trouble': ['The server cannot read its logs, so the live feed stands still: %e',
                   'سرور نمی‌تواند لاگ‌هایش را بخواند و فید زنده متوقف است: %e'],
  'feed.buffered': ['%n buffered', '%n در بافر'],
  'feed.shown':    ['%s shown / %n buffered', '%s نمایش / %n در بافر'],
  'feed.empty':    ['nothing yet — traffic will appear here as it happens',
                    'هنوز چیزی نیست — ترافیک به‌محض وقوع اینجا ظاهر می‌شود'],
  'feed.noSni':    ['no site name', 'بدون نام سایت'],
  'feed.unused':   ['opened, never used', 'باز شد، استفاده نشد'],
  'feed.unusedWhy': ['Browsers open connections in advance, and some they never use. No name and no data came on this one: nothing failed.',
    'مرورگرها از پیش اتصال باز می‌کنند و بعضی را هرگز استفاده نمی‌کنند. روی این یکی نه نامی آمد و نه داده‌ای: چیزی خراب نشده.'],

  'allow.addTitle': ['Add a domain', 'افزودن دامنه'],
  'allow.addWarn': ['Add a name only after seeing it fail: what works directly gets worse through the proxy.',
    'نامی را فقط بعد از دیدن خرابی‌اش اضافه کن: چیزی که مستقیم کار می‌کند از مسیر پروکسی بدتر می‌شود.'],
  'allow.addHelp': [
    'Every line here means “route this through the proxy.” sniproxy is ' +
    'TCP-only and needs an SNI or a Host header — UDP services and binary ' +
    'protocols cannot be proxied at all.',
    'هر خط اینجا یعنی «این را از مسیر پروکسی عبور بده». sniproxy فقط TCP ' +
    'است و به SNI یا هدر Host نیاز دارد — سرویس‌های UDP و پروتکل‌های باینری ' +
    'اصلاً پروکسی‌شدنی نیستند.'],
  'allow.preview':  ['Preview change', 'پیش‌نمایش تغییر'],
  'allow.listTitle':['Domain list', 'لیست دامنه‌ها'],
  'allow.filterPh': ['filter…', 'فیلتر…'],
  'allow.history':  ['Changes since the dashboard started', 'تغییرها از زمان روشن شدن داشبورد'],
  'allow.disableBtn':['Disable…', 'غیرفعال…'],
  'allow.disableNote':['disabled from dashboard', 'از داشبورد غیرفعال شد'],
  'allow.dupes':    ['%n duplicate line(s)', '%n خط تکراری'],
  'allow.dedupe':   ['Remove duplicates…', 'حذف تکراری‌ها…'],
  'allow.invalid':  ['%n unparsable line(s)', '%n خط غیرقابل تفسیر'],
  'allow.redReview': ['Review…', 'بررسی…'],
  'allow.redHint': ['The broader suffix beside each covers it. Commenting them out changes nothing for clients.',
    'پسوند گسترده‌تر کنار هر کدام آن را پوشش می‌دهد. کامنت‌کردنشان برای کلاینت‌ها چیزی را عوض نمی‌کند.'],
  'allow.redCover': ['Covered by', 'پوشش با'],
  'allow.redAll':  ['Choose all', 'انتخاب همه'],
  'allow.redGo':   ['Preview commenting out %n…', 'پیش‌نمایش توضیح کردن %n مورد…'],
  'allow.redundant':['%n entr(ies) already covered by a broader suffix',
                     '%n ورودی که از قبل توسط پسوند گسترده‌تری پوشش داده شده'],
  'allow.building': ['building plan…', 'در حال ساخت طرح…'],
  'allow.refused':  ['Refused.', 'رد شد.'],
  'allow.applyWarn': [
    'This will: write the file (after a timestamped backup to <code>%b</code>), ' +
    'run <code>%s</code>, then restart <code>%u</code>. The restart is not ' +
    'optional — sniproxy only reads its config at startup.',
    'این کار: فایل را می‌نویسد (پس از یک پشتیبان زمان‌دار در <code>%b</code>)، ' +
    '<code>%s</code> را اجرا می‌کند، و بعد <code>%u</code> را ری‌استارت می‌کند. ' +
    'ری‌استارت اختیاری نیست — sniproxy کانفیگش را فقط در زمان شروع می‌خواند.'],
  'allow.typeToConfirm': ['Type <code>%t</code> to confirm:',
                          'برای تأیید <code>%t</code> را تایپ کن:'],
  'allow.applyWarnSame': [
    'The active names stay exactly the same, in the same order. This will only write the file (after a timestamped ' +
    'backup to <code>%b</code>). <strong>The update script does not run and nothing is restarted.</strong>',
    'نام‌های فعال دقیقاً همان‌ها و به همان ترتیب می‌مانند. این کار فقط فایل را می‌نویسد (پس از یک پشتیبان زمان‌دار در ' +
    '<code>%b</code>). <strong>اسکریپت به‌روزرسانی اجرا نمی‌شود و چیزی ری‌استارت نمی‌شود.</strong>'],
  'allow.appliedSame': ['Applied. The active names did not change, so nothing was restarted.', 'اعمال شد. نام‌های فعال عوض نشدند، پس چیزی ری‌استارت نشد.'],
  'mirror.restartsThere': [
    'The other server runs version %v. Before 1.11.0 it restarts its services with every change, also with this one.',
    'سرور دیگر نسخهٔ %v را اجرا می‌کند. نسخه‌های پیش از 1.11.0 با هر تغییری سرویس‌ها را ری‌استارت می‌کنند، با این یکی هم.'],
  'allow.applyBtn': ['Apply &amp; restart', 'اعمال و ری‌استارت'],
  'allow.applying': ['applying…', 'در حال اعمال…'],
  'allow.applied':  ['Applied.', 'اعمال شد.'],
  'allow.failed':   ['Failed.', 'شکست خورد.'],
  'allow.observedUnder': ['Subdomains already observed under %t (%n)',
                          'زیردامنه‌های مشاهده‌شده زیر %t (%n)'],

  'lk.resolver': ['DNS server', 'سرور DNS'],
  'lk.check':    ['Check', 'بررسی'],
  'lk.help': [
    'Matching is on the <em>query name only</em> — CNAME targets are never ' +
    'matched. A suffix matches its own root and every subdomain under it.',
    'تطبیق فقط روی <em>نام پرسش</em> انجام می‌شود — هدف CNAME هرگز تطبیق ' +
    'داده نمی‌شود. یک پسوند، خود ریشه و همه‌ی زیردامنه‌های زیر آن را می‌گیرد.'],
  'lk.querying': ['querying…', 'در حال پرسش…'],
  'lk.queryName':['query name', 'نام پرسش'],
  'lk.matched':  ['matched suffix', 'پسوند تطبیق‌یافته'],
  'lk.none':     ['none', 'هیچ'],
  'lk.bareRoot': ['bare root', 'ریشه‌ی خالی'],
  'lk.spoofedTo':['answered with one of our addresses',
                  'با یکی از آدرس‌های ما پاسخ داده شد'],
  'lk.expected': ['expected spoof target', 'آدرس جعل مورد انتظار'],
  'lk.covering': ['Active suffixes that cover this name',
                  'پسوندهای فعالی که این نام را پوشش می‌دهند'],
  'lk.noAnswer': ['(no answer)', '(بدون پاسخ)'],
  'lk.shouldSuppress': ['should be suppressed', 'باید حذف می‌شد'],

  'sync.title':  ['Make the two lists the same', 'یکسان کردن دو لیست'],
  'sync.help': [
    'Copies the whole domains.txt from one server to the other, comments, ' +
    'groups and disabled lines included, through the paired connection. The ' +
    'server that changes takes a backup first and puts its old file back if ' +
    'a restart fails.',
    'کل domains.txt را، با توضیح‌ها، گروه‌ها و خط‌های غیرفعال، از راه اتصال جفت‌شده ' +
    'از یک سرور به دیگری کپی می‌کند. سروری که تغییر می‌کند اول نسخهٔ پشتیبان ' +
    'می‌گیرد و اگر راه‌اندازی دوباره شکست بخورد، فایل قبلی را برمی‌گرداند.'],
  'sync.dir':    ['Which way', 'کدام طرف'],
  'sync.push':   ['From here to %n: it gets this list', 'از اینجا به %n: این لیست را می‌گیرد'],
  'sync.pull':   ['From %n to here: this server gets its list', 'از %n به اینجا: این سرور لیست آن را می‌گیرد'],
  'sync.reading':['Reading both files…', 'در حال خواندن هر دو فایل…'],
  'sync.start':  ['%c start being proxied on %s', '%c نام روی %s پروکسی می‌شوند'],
  'sync.stop':   ['%c stop being proxied on %s', '%c نام روی %s دیگر پروکسی نمی‌شوند'],
  'sync.other':  ['%c lines change only comments, groups or disabled lines',
                  '%c خط فقط توضیح، گروه یا خط غیرفعال را عوض می‌کند'],
  'sync.counts': ['%s has %a lines and %b names now; it will have %c lines and %d names.',
                  '%s الان %a خط و %b نام دارد؛ بعد از این %c خط و %d نام خواهد داشت.'],
  'sync.confirm':['Type %s to confirm', 'برای تأیید %s را تایپ کن'],
  'sync.shrinkConfirm': ['and type %w as well', 'و %w را هم تایپ کن'],
  'sync.go':     ['Change the list of %s', 'لیست %s را عوض کن'],
  'sync.willRestart': ['The active names of %s change: it regenerates and restarts its services.', 'نام‌های فعال %s عوض می‌شوند: بازتولید می‌کند و سرویس‌ها را ری‌استارت می‌کند.'],
  'sync.willNot': ['The active names of %s stay exactly the same, in the same order: only its file is written, and nothing is restarted.', 'نام‌های فعال %s دقیقاً همان‌ها و به همان ترتیب می‌مانند: فقط فایلش نوشته می‌شود و چیزی ری‌استارت نمی‌شود.'],
  'sync.writing': ['Writing…', 'در حال نوشتن…'],
  'sync.running':['Writing… the target server regenerates and restarts.',
                  'در حال نوشتن… سرور مقصد فایل‌ها را دوباره می‌سازد و راه‌اندازی می‌کند.'],
  'sync.done':   ['Done: %s has the same list now.', 'انجام شد: %s اکنون همین لیست را دارد.'],
  'sync.failed': ['Not done.', 'انجام نشد.'],
  'sync.notTold':['The other server could not be told; it is in this audit log only.',
                  'به سرور دیگر خبر داده نشد؛ فقط در گزارش تغییرات همین سرور ثبت شد.'],
  'sync.open':   ['Make them the same…', 'یکسانشان کن…'],
  'peer.probe':    ['Test the connection', 'بررسی اتصال'],
  'peer.fetch':    ['Fetch & diff over SSH', 'دریافت و مقایسه با SSH'],
  'peer.sshMode':  ['Over SSH', 'از راه SSH'],
  'peer.pasteMode':['Paste mode (no SSH needed)', 'حالت چسباندن (بدون نیاز به SSH)'],
  'peer.pasteGo':  ['Diff pasted list', 'مقایسه لیست چسبانده‌شده'],
  'peer.help': [
    'Both servers must carry an identical list. Clients alternate between ' +
    'the two nameservers, so any divergence shows up as intermittent ' +
    'behaviour — a game that works every other launch.',
    'هر دو سرور باید لیست یکسانی داشته باشند. کلاینت‌ها بین دو سرور ' +
    'جابه‌جا می‌شوند، پس هر ناهمگونی به‌شکل رفتار متناوب ظاهر می‌شود — بازی‌ای ' +
    'که یک بار در میان کار می‌کند.'],
  'peer.fetching': ['fetching over SSH…', 'در حال دریافت با SSH…'],
  'peer.apiMode':  ['Compared through the signed API', 'مقایسه از راه API امضاشده'],
  'peer.apiAgain': ['Compare again', 'دوباره مقایسه کن'],
  'peer.apiReading': ['reading the list of %n through the signed API…',
                      'در حال خواندن لیست %n از راه API امضاشده…'],
  'peer.apiMeta':  ['Paired with %n (%h): compared through the signed API, no SSH needed.',
                    'جفت‌شده با %n (%h): از راه API امضاشده مقایسه شد، بدون نیاز به SSH.'],
  'peer.apiDown':  ['Paired with %n (%h), but it does not answer: %m',
                    'با %n (%h) جفت شده، اما جواب نمی‌دهد: %m'],
  'peer.onlyOn':   ['Only on %s (%n)', 'فقط روی %s (%n)'],
  'peer.counts':   ['%a: %x entries · %b: %y entries',
                    '%a: %x ورودی · %b: %y ورودی'],
  'peer.reachable':['reachable', 'قابل دسترسی'],
  'peer.unreachable':['unreachable', 'غیرقابل دسترسی'],

  'bk.diffTitle': ['Diff vs current', 'مقایسه با نسخه فعلی'],
  'bk.select':    ['select a backup', 'یک پشتیبان انتخاب کن'],
  'bk.identical': ['(identical)', '(یکسان)'],
  'bk.count':     ['%n backups in %d', '%n پشتیبان در %d'],
  'bk.none':      ['No backup yet. One is taken before every change of the domain list.',
                   'هنوز پشتیبانی نیست. پیش از هر تغییر لیست دامنه‌ها یکی گرفته می‌شود.'],
  'bk.diffBtn':   ['Compare', 'مقایسه'],
  'bk.planBtn':   ['Prepare restoring %n', 'آماده‌سازی بازگردانی %n'],
  'bk.planning':  ['Comparing with the list now…', 'در حال مقایسه با لیست فعلی…'],
  'bk.planWhat':  ['Restoring %n makes these changes to the list as it is now:',
                   'بازگردانی %n این تغییرها را در لیست فعلی می‌دهد:'],
  'bk.restoreBtn':['Restore %n', 'بازگردانی %n'],
  'bk.restored':  ['Restored, regenerated and restarted.',
                   'بازگردانی شد، بازتولید و ری‌استارت انجام شد.'],

  'pw.client': ['Client IP', 'آی‌پی کلاینت'],
  'pw.start':  ['Start capture', 'شروع ضبط'],
  'pw.stop':   ['Stop', 'توقف'],
  'pw.help': [
    'Shows TCP SYNs to ports other than 53/80/443 that never got a SYN-ACK. ' +
    'This is the signature of the CODM downloader problem: a binary Tencent ' +
    'GCloud protocol on 8080/8085/8013 with no SNI and no Host header, which ' +
    'sniproxy cannot route. Hosts appearing here must stay on the direct ' +
    'path — proxying them makes things worse.',
    'بسته‌های SYN به پورت‌هایی غیر از ۵۳/۸۰/۴۴۳ را نشان می‌دهد که هرگز ' +
    'SYN-ACK نگرفته‌اند. این امضای مشکل دانلودر CODM است: یک پروتکل باینری ' +
    'Tencent GCloud روی ۸۰۸۰/۸۰۸۵/۸۰۱۳ بدون SNI و بدون هدر Host، که sniproxy ' +
    'نمی‌تواند مسیریابی‌اش کند. میزبان‌هایی که اینجا ظاهر می‌شوند باید روی مسیر ' +
    'مستقیم بمانند — پروکسی‌کردنشان وضع را بدتر می‌کند.'],
  'pw.capturing': ['capturing', 'در حال ضبط'],
  'pw.stopped':   ['stopped', 'متوقف'],
  'pw.detail':    ['on %i, %s elapsed (max %m s), %p SYNs in flight',
                   'روی %i، %s ثانیه گذشته (حداکثر %m ثانیه)، %p بسته SYN در پرواز'],
  'pw.ignoring':  ['ignoring ports %p', 'نادیده‌گرفتن پورت‌های %p'],
  'pw.disabled': [
    'Watching for blocked ports is off in config.ini. It runs a continuous packet ' +
    'capture, so it is opt-in: set <code>[portwatch] enabled = true</code> ' +
    'and restart the dashboard.',
    'رصد پورت در config.ini غیرفعال است. یک ضبط پیوسته‌ی بسته اجرا می‌کند، پس ' +
    'باید صریحاً فعال شود: <code>[portwatch] enabled = true</code> را تنظیم کن ' +
    'و داشبورد را ری‌استارت کن.'],
  'pw.noneYet': ['No unanswered SYNs yet. Reproduce the failure on the device now.',
                 'هنوز هیچ SYN بی‌پاسخی نیست. الان خرابی را روی دستگاه بازتولید کن.'],

  'logs.lines': ['Lines', 'تعداد خط'],
  'logs.load':  ['Load', 'بارگذاری'],
  'logs.loading': ['loading…', 'در حال بارگذاری…'],
  'logs.lastStop': ['%u was last stopped at %w. The journal just before that:',
                    '%u آخرین بار در %w متوقف شد. ژورنال درست پیش از آن:'],
  'logs.noStop': ['%u has not been stopped since this server started.',
                  '%u از زمان روشن‌شدن این سرور متوقف نشده است.'],

  'nav.menu':    ['Menu', 'منو'],

  'ov.server': ['Server', 'سرور'],
  'ov.proxy':  ['Proxy', 'پروکسی'],
  'ov.now':    ['Failing now', 'خرابی همین حالا'],
  'ov.look':   ['Attention', 'نیاز به بررسی'],
  'events.worst': ['At its worst: %w (%t)', 'بدترین حالت: %w (%t)'],
  'ov.loading': ['Checking…', 'در حال بررسی…'],
  'ov.lastKnown': ['last known: %w', 'آخرین وضعیت: %w'],
  'ov.unreachable': ['Cannot reach the dashboard. What you see may be old.',
                     'ارتباط با داشبورد قطع است. آنچه می‌بینی ممکن است قدیمی باشد.'],
  'ov.serverOk':   ['Healthy', 'سالم'],
  'ov.serverWarn': ['Needs attention', 'نیاز به توجه دارد'],
  'ov.serverBad':  ['Failing', 'خراب است'],
  'ov.proxyOk':    ['Working', 'کار می‌کند'],
  'ov.proxyWarn':  ['Degraded', 'مشکل دارد'],
  'ov.proxyBad':   ['Not working', 'کار نمی‌کند'],
  'ov.proxyIdle':  ['No traffic', 'بدون ترافیک'],
  'ov.nothing':    ['Nothing', 'هیچ'],
  'ov.problemsN':  ['%n problems', '%n مشکل'],
  'ov.problem1':   ['1 problem', '۱ مشکل'],
  /* What stands in the menu's column has the room of about 25 letters; the
     whole is on hover. */
  'ov.serverOkSub': ['Services and list in order', 'سرویس‌ها و لیست درست‌اند'],
  'ov.serverOkFull': ['Services are up and the allow-list is in effect',
                      'سرویس‌ها روشن‌اند و لیست دامنه‌ها اعمال شده'],
  'ov.rateSub': ['%s failed in %m min', '%s ناموفق در %m دقیقه'],
  'ov.rateFull': ['%p of %c connections failed in the last %m minutes',
                  '%p از %c اتصال در %m دقیقه‌ی اخیر ناموفق بود'],
  'ov.idleSub': ['No connection in %m min', '%m دقیقه بدون اتصال'],
  'ov.idleFull': ['No connections in the last %m minutes',
                  'در %m دقیقه‌ی اخیر اتصالی نبوده'],
  'ov.nothingSub': ['Few failures, as usual', 'خطا کم است، مثل همیشه'],
  'ov.nothingFull': ['Failures are at their usual low level',
                     'خطاها در حد کم و معمول است'],
  'ov.failRate': ['failed', 'ناموفق'],
  'ov.failingTitle': ['Destinations with failures', 'مقصدهای دارای خطا'],
  'ov.failingSub': ['last %m minutes, from %n connections on', '%m دقیقهٔ اخیر، حداقل %n اتصال'],
  'ov.failingNone': ['No failed connection in the last %m minutes.',
                     'در %m دقیقه‌ی اخیر هیچ اتصالی ناموفق نبوده است.'],
  'ov.noName': ['(client sent no name)', '(کلاینت نامی نفرستاده)'],
  'ov.noNameHelp': [
    'These clients opened a connection without saying which site they want, so ' +
    'sniproxy had nothing to route on. Adding a domain cannot fix this.',
    'این کلاینت‌ها بدون اعلام نام سایت وصل شده‌اند، پس sniproxy مبنایی برای ' +
    'مسیریابی نداشته است. اضافه‌کردن دامنه این را درست نمی‌کند.'],
  'ov.failedOf': ['%p of %c failed', '%p از %c ناموفق'],
  'ov.components': ['Components', 'اجزا'],
  'ov.clientsN': ['%n clients', '%n کلاینت'],
  'ov.client1': ['1 client', '۱ کلاینت'],
  'ov.failingAlone': ['No destination failed for %n clients or more in the last %m minutes.', 'در %m دقیقهٔ اخیر هیچ مقصدی برای %n کلاینت یا بیشتر خطا نداشت.'],
  'ov.clientsUnknown': ['of whom is not known: from before the start', 'از چه کسی، معلوم نیست: پیش از شروع داشبورد بوده'],
  'ov.alone': ['Left out: %n where only one client failed.', '%n مقصد نیامده که فقط برای یک کلاینت خطا داشت.'],
  'ov.aloneFew': ['Left out: %n where fewer than %c clients failed.', '%n مقصد نیامده که برای کمتر از %c کلاینت خطا داشت.'],
  'ov.failingFew': ['No destination with %n connections or more has a failure in the last %m minutes.',
                    'در %m دقیقهٔ اخیر هیچ مقصدی با %n اتصال یا بیشتر خطا ندارد.'],
  'ov.hide':   ['Known, hide', 'می‌دانم، پنهان کن'],
  'ov.hideHelp': ['This destination always fails and cannot be repaired here: leave it out of this list, of the failure rate and of the failure warning. It can be undone. The domain list is not changed.',
                  'این مقصد همیشه خراب است و از اینجا درست نمی‌شود: از این فهرست، از درصد خطا و از هشدار خطا کنار گذاشته شود. قابل برگشت است و لیست دامنه‌ها عوض نمی‌شود.'],
  'ov.unhide': ['Show it again', 'دوباره نشان بده'],
  'ov.hidden1': ['1 known destination hidden', '۱ مقصد همیشه‌خراب پنهان است'],
  'ov.hiddenN': ['%n known destinations hidden', '%n مقصد همیشه‌خراب پنهان است'],
  'ov.hiddenShow': ['show', 'نمایش'],
  'ov.hiddenClose': ['close', 'بستن'],
  'ov.hiddenWorks': ['%n of them work again', '%n تای آن‌ها دوباره کار می‌کند'],
  'ov.hiddenBy': ['hidden by', 'پنهان‌شده توسط'],
  'ov.worksAgain': ['works again', 'دوباره کار می‌کند'],
  'ov.noConns': ['no connection now', 'الان اتصالی ندارد'],
  'ov.logs': ['Logs', 'لاگ‌ها'],
  'ov.logsAll': ['Logs and activity log', 'لاگ‌ها و ثبت فعالیت'],
  'ov.actIsOff': ['the activity log is off', 'ثبت فعالیت خاموش است'],
  'ov.act.waiting': ['waiting for the first', 'منتظر اولین دریافت'],
  'ov.names': ['User names', 'نام کاربرها'],
  'ov.namesNote': ['When the user names were last fetched.', 'زمان آخرین دریافت نام کاربرها.'],
  'ov.namesOld': ['The other system does not answer: the names may be out of date.', 'سیستم دیگر جواب نمی‌دهد: شاید نام‌ها قدیمی باشند.'],

  'nm.users':  ['Active users now', 'کاربر فعال الان'],
  'nm.addresses': ['Active IPs now', 'آدرس فعال الان'],
  'nm.ofUsers': ['of %n users', 'از %n کاربر'],
  'nm.ofAddresses': ['of %n IPs', 'از %n آدرس'],
  'nm.usersHelp': ['Users with a connection or a DNS answer in the last 5 minutes. An address that nobody is known for counts as one.',
                   'کاربرانی که در ۵ دقیقهٔ اخیر یک اتصال یا یک جواب DNS داشته‌اند. آدرسی که صاحبش معلوم نیست، یکی شمرده می‌شود.'],
  'nm.addressesHelp': ['Client addresses with a connection or a DNS answer in the last 5 minutes.',
                       'آدرس‌هایی که در ۵ دقیقهٔ اخیر یک اتصال یا یک جواب DNS داشته‌اند.'],
  'nm.noDns': ['Only connections are counted now: the activity log is not recording, or has just begun.',
               'الان فقط اتصال‌ها شمرده می‌شوند: لاگ فعالیت ثبت نمی‌کند، یا تازه شروع شده است.'],
  'nm.ofHelp': ['Below it: how many have an address at this moment.', 'زیر آن: چند تا همین حالا آدرس دارند.'],
  'nm.conns':  ['Conns · 15 min', 'اتصال · ۱۵ دقیقه'],
  'nm.failed': ['%p failed', '%p ناموفق'],
  'nm.connsHelp': ['Through the proxy in the last 15 minutes, and the share that failed. Playing, downloading and everything else together. Known destinations that are hidden are left out.',
                   'از پروکسی در ۱۵ دقیقهٔ اخیر، و سهم ناموفق آن. بازی کردن، دانلود و هر چیز دیگر با هم. مقصدهای همیشه‌خرابی که پنهان شده‌اند شمرده نمی‌شوند.'],
  'nm.dns':    ['DNS / minute', 'کوئری در دقیقه'],
  'nm.dnsAnswers': ['DNS answers that the activity log recorded in its last minute.', 'جواب‌های DNS که لاگ فعالیت در آخرین دقیقه ثبت کرده است.'],
  'nm.dnsUnbound': ['Questions that reached unbound, on average between its last two checks: what dnsdist answers from its own cache is not in it.',
                     'پرسش‌هایی که به unbound رسیده، میانگین بین دو بررسی آخر: آنچه dnsdist از کش خودش جواب می‌دهد در آن نیست.'],
  'nm.dnsNone': ['Not known: the activity log is not recording, and unbound has not been checked twice yet.',
                 'معلوم نیست: لاگ فعالیت ثبت نمی‌کند و unbound هنوز دو بار بررسی نشده است.'],
  'nm.cached': ['%p from cache', '%p از کش'],
  'nm.cachedHelp': ['From cache: the share that unbound had in its own cache, between its last two checks.',
                    'از کش: سهمی که unbound در کش خودش داشت، بین دو بررسی آخر.'],
  'nm.net':    ['Network now', 'مصرف شبکه'],
  'nm.net2':   ['Network · Mb/s', 'شبکه · مگابیت'],
  'nm.unit':   ['Mb/s', 'مگابیت'],
  'nm.peak':   ['7d peak: %v', 'اوج ۷ روز: %v'],
  'nm.netHelp': ['The larger of received and sent, over all network cards of this server. The use of the tunnel alone is not measured.',
                 'بیشترینِ دریافت و ارسال، روی همهٔ کارت‌های شبکهٔ این سرور. مصرف خود تونل جدا اندازه‌گیری نمی‌شود.'],
  'nm.change': ['Against an hour ago: %n', 'نسبت به یک ساعت پیش: %n'],

  'gm.title':  ['Games and other groups', 'بازی‌ها و گروه‌های دیگر'],
  'gm.sub':    ['connections of the last %m minutes, by group of the domain list', 'اتصال‌های %m دقیقهٔ اخیر، به تفکیک گروه لیست'],
  'gm.help':   ['A tile says whether the connections of a group work, not how much is played: one group holds both playing and downloading, and what the data is spent on is under Traffic, By group. Coloured from %n connections on, and only if at least %c clients had failures. First are the groups that an admin has marked as important, then those in trouble. An address that nobody is known for counts as one user.',
    'هر کاشی می‌گوید اتصال‌های یک گروه کار می‌کنند یا نه، نه اینکه چقدر بازی می‌شود: یک گروه هم بازی کردن را در خود دارد هم دانلود را، و اینکه داده صرف چه شده در بخش ترافیک، «به تفکیک گروه» است. رنگ از %n اتصال به بالا، و فقط وقتی دست‌کم %c کلاینت خطا داشته باشند. اول گروه‌هایی می‌آیند که مدیر مهم علامت زده، بعد آن‌هایی که مشکل دارند. آدرسی که کاربرش معلوم نیست یک کاربر حساب می‌شود.'],
  'gm.oneUser': ['only one user has failures', 'فقط یک کاربر خطا دارد'],
  'gm.onlyFew': ['only %u have failures', 'فقط %u خطا دارند'],
  'gm.oneAddress': ['only one address has failures', 'فقط یک آدرس خطا دارد'],
  'gm.unseen1': ['One group in trouble is not of this platform.', 'یک گروهِ دارای مشکل از این پلتفرم نیست.'],
  'gm.unseen': ['%n groups in trouble are not of this platform.', '%n گروهِ دارای مشکل از این پلتفرم نیستند.'],
  'gm.noPlat': ['No group for %p had a connection in the last %m minutes.', 'در %m دقیقهٔ اخیر هیچ گروهی برای %p اتصال نداشت.'],
  'gm.since':  ['users counted since %t', 'شمارش کاربرها از %t'],
  'gm.all':    ['All %n groups', 'همهٔ %n گروه'],
  'gm.list':   ['Domain list', 'لیست دامنه‌ها'],
  'gm.none':   ['No connection in the last %m minutes.', 'در %m دقیقهٔ اخیر اتصالی نبود.'],
  'gm.noGroups': ['The domain list has no groups yet: they are made under Domains.', 'لیست دامنه‌ها هنوز گروهی ندارد: گروه‌ها در بخش دامنه‌ها ساخته می‌شوند.'],
  'gm.noGroup': ['without a group', 'بدون گروه'],
  'gm.usersN': ['%n users', '%n کاربر'],
  'gm.user1':  ['1 user', '۱ کاربر'],
  'gm.addressesN': ['%n IPs', '%n آدرس'],
  'gm.address1': ['1 IP', '۱ آدرس'],
  'gm.hit':    ['failures of %u', 'خطا برای %u'],
  'gm.more':   ['Show %n more', 'نمایش %n گروه دیگر'],
  'gm.fewer':  ['Show the worst only', 'فقط بدترین‌ها'],
  'gm.close':  ['Close', 'بستن'],
  'gm.asOf':   ['at %t', 'در %t'],
  'gm.names':  ['Names that fail', 'نام‌هایی که خطا دارند'],
  'gm.usersHit': ['Users affected', 'کاربران گرفتار'],
  'gm.addressesHit': ['Addresses affected', 'آدرس‌های گرفتار'],
  'gm.chart':  ['Connections, last %h hours', 'اتصال‌ها، %h ساعت اخیر'],
  'gm.noFail': ['Nothing failed in the last %m minutes.', 'در %m دقیقهٔ اخیر خطایی نبود.'],
  'gm.nobody': ['Nobody.', 'هیچ‌کس.'],
  'gm.andMore': ['and %n more', 'و %n تای دیگر'],
  'gm.failedN': ['%n failed', '%n ناموفق'],
  'gm.worked': ['worked', 'موفق'],
  'gm.failed': ['failed', 'ناموفق'],

  /* 1.16.0: queries per user, unusual use, groups, tests of the games, names that may be missing */
  'tab.usage': ['DNS queries', 'درخواست‌های DNS'],
  'tab.unusual': ['Unusual use', 'مصرف غیرعادی'],
  'tab.groups': ['By group', 'به تفکیک گروه'],
  'tab.missing': ['Maybe missing', 'شاید جا مانده'],
  'uq.help': ['Counted are the answers that this server sent over UDP, those from its cache too: the ones the activity log sees. Not counted: DNS over TCP, a question that got no answer, and everything while recording was off. Failed means SERVFAIL or REFUSED; no such name means NXDOMAIN. The busiest minute is the one with the most queries. Of the other minutes, those with fewer than 20 are kept only as part of their hour.',
    'شمرده می‌شود: پاسخ‌هایی که این سرور با UDP فرستاده، پاسخ‌های کش هم؛ یعنی همان چیزی که لاگ فعالیت می‌بیند. شمرده نمی‌شود: DNS روی TCP، درخواستی که جواب نگرفته، و هر چه موقع خاموش بودن ثبت بوده. ناموفق یعنی SERVFAIL یا REFUSED؛ نام ناموجود یعنی NXDOMAIN. پرترین دقیقه دقیقه‌ای است که بیشترین درخواست را داشته؛ از بقیهٔ دقیقه‌ها، آن‌هایی که کمتر از ۲۰ درخواست دارند فقط در جمع ساعتشان نگه داشته می‌شوند.'],
  'uq.spread': ['The spread over all', 'پراکندگی روی همه'],
  'uq.spreadHint': ['Each one’s busiest minute, hour and day: this is what a limit is chosen from.',
    'پرترین دقیقه، ساعت و روز هر کدام: محدودیت را از روی همین انتخاب می‌کنند.'],
  'uq.whatIf': ['What if there were a limit?', 'اگر محدودیتی بود؟'],
  'uq.whatIfHint': ['This only counts, over the last 7 days and today. It limits nothing.', 'این فقط می‌شمارد، برای ۷ روز اخیر و امروز. هیچ چیزی را محدود نمی‌کند.'],
  'uq.limit': ['Queries', 'تعداد درخواست'],
  'uq.inMinute': ['per minute', 'در دقیقه'],
  'uq.inHour': ['per hour', 'در ساعت'],
  'uq.inDay': ['per day', 'در روز'],
  'uq.count': ['Count', 'بشمار'],
  'uq.find': ['User or address', 'کاربر یا آدرس'],
  'uq.csv': ['CSV', 'CSV'],
  'uq.n': ['queries', 'درخواست'],
  'uq.day': ['busiest day', 'پرترین روز'],
  'uq.hour': ['busiest hour', 'پرترین ساعت'],
  'uq.minute': ['busiest minute', 'پرترین دقیقه'],
  'uq.failed': ['failed', 'ناموفق'],
  'uq.nx': ['no such name', 'نام ناموجود'],
  'uq.perMinute': ['the busiest minute', 'پرترین دقیقه'],
  'uq.perHour': ['the busiest hour', 'پرترین ساعت'],
  'uq.perDay': ['the busiest day', 'پرترین روز'],
  'uq.median': ['median', 'میانه'],
  'uq.most': ['highest', 'بیشترین'],
  'uq.spreadUsers': ['Over %n users. 95% means: 95 of 100 stay at or under it.', 'روی %n کاربر. ۹۵٪ یعنی از هر ۱۰۰ نفر ۹۵ نفر به این عدد می‌رسند یا کمترند.'],
  'uq.spreadBoth': ['Over %n users and %a addresses that nobody is known for. 95% means: 95 of 100 stay at or under it.',
    'روی %n کاربر و %a آدرس که کاربرشان معلوم نیست. ۹۵٪ یعنی از هر ۱۰۰ تا ۹۵ تا به این عدد می‌رسند یا کمترند.'],
  'uq.spreadIps': ['Over %n addresses. 95% means: 95 of 100 stay at or under it.', 'روی %n آدرس. ۹۵٪ یعنی از هر ۱۰۰ آدرس ۹۵ تا به این عدد می‌رسند یا کمترند.'],
  'uq.countUsers': ['%n users', '%n کاربر'],
  'uq.countIps': ['%n addresses', '%n آدرس'],
  'uq.first': ['the first %n are shown', '%n تای اول نشان داده شده'],
  'uq.over': ['over time', 'در طول زمان'],
  'uq.none': ['No query is counted in this window.', 'در این بازه درخواستی شمرده نشده.'],
  'uq.notFound': ['Nobody like that in this window.', 'در این بازه کسی با این مشخصات نیست.'],
  'uq.off': ['The activity log is switched off: nothing is counted.', 'لاگ فعالیت خاموش است: چیزی شمرده نمی‌شود.'],
  'uq.since': ['Counted since %t.', 'از %t شمرده می‌شود.'],
  'uq.overMinute': ['%n of %of would have been over %l queries a minute, in %k minutes together.',
    '%n تا از %of تا بیشتر از %l درخواست در دقیقه داشتند، روی هم در %k دقیقه.'],
  'uq.overHour': ['%n of %of would have been over %l queries an hour, in %k hours together.',
    '%n تا از %of تا بیشتر از %l درخواست در ساعت داشتند، روی هم در %k ساعت.'],
  'uq.overDay': ['%n of %of would have been over %l queries a day, on %k days together.', '%n تا از %of تا بیشتر از %l درخواست در روز داشتند، روی هم در %k روز.'],
  'uq.nobodyMinute': ['Nobody of %of would have been over %l queries a minute.', 'هیچ‌کدام از %of تا بیشتر از %l درخواست در دقیقه نداشت.'],
  'uq.nobodyHour': ['Nobody of %of would have been over %l queries an hour.', 'هیچ‌کدام از %of تا بیشتر از %l درخواست در ساعت نداشت.'],
  'uq.nobodyDay': ['Nobody of %of would have been over %l queries a day.', 'هیچ‌کدام از %of تا بیشتر از %l درخواست در روز نداشت.'],
  'uq.leastMinute': ['Of both, the busiest minute is “at least”: single minutes are kept from 20 queries on.', 'برای هر دو سرور، پرترین دقیقه یعنی «دست‌کم»: دقیقه‌ها از ۲۰ درخواست به بالا جدا نگه داشته می‌شوند.'],
  'uq.least': ['At least: a minute is kept singly only from 20 queries on one server, so a few that only the sum has over it can be missing.', 'دست‌کم: هر دقیقه فقط از ۲۰ درخواست روی یک سرور به بالا جدا نگه داشته می‌شود؛ پس چند موردی که فقط جمعشان بالاتر است ممکن است نیامده باشد.'],
  'uq.overMore': ['%q queries were above it.', '%q درخواست بالاتر از آن بود.'],
  'uq.minutes': ['minutes over', 'دقیقهٔ بالاتر'],
  'uq.hours': ['hours over', 'ساعت بالاتر'],
  'uq.days': ['days over', 'روز بالاتر'],
  'uq.mostThen': ['the most', 'بیشترین'],
  'uq.when': ['when that was', 'چه زمانی'],
  'uu.help': ['What looks like abuse or a broken device, from the counted answers. Names are looked at only for an address that is over a count already. An entry begins after some minutes in a row and ends by itself, at a lower limit than it began with. Nobody is blocked or slowed down.',
    'چیزی که شبیه سوءاستفاده یا دستگاه خراب است، از روی پاسخ‌های شمرده‌شده. نام‌ها فقط برای آدرسی نگاه می‌شوند که تعدادش از حد گذشته. هر مورد بعد از چند دقیقهٔ پشت سر هم شروع می‌شود و خودش تمام می‌شود، با حدی پایین‌تر از حد شروع. کسی مسدود یا کند نمی‌شود.'],
  'uu.only': ['This only shows. Nobody is blocked or slowed down.', 'این فقط نشان می‌دهد. کسی مسدود یا کند نمی‌شود.'],
  'uu.now': ['Now', 'الان'],
  'uu.ended': ['Ended in the last days', 'تمام‌شده در روزهای اخیر'],
  'uu.known': ['Known, left alone', 'شناخته‌شده، کاری نداریم'],
  'uu.nobody': ['Addresses that no user is known for', 'آدرس‌هایی که کاربرشان معلوم نیست'],
  'uu.nobodyHint': ['They used this server in the last 24 hours, and the system with the users says nothing of them.',
    'در ۲۴ ساعت اخیر از این سرور استفاده کرده‌اند و سیستم کاربرها چیزی از آن‌ها نمی‌گوید.'],
  'uu.limits': ['What counts as unusual', 'چه چیزی غیرعادی حساب می‌شود'],
  'uu.limitsHint': ['The limits stand in the config file, under [unusual].', 'حدها در فایل تنظیمات هستند، زیر [unusual].'],
  'uu.flood': ['A flood', 'سیل درخواست'],
  'uu.nx': ['Names that do not exist', 'نام‌های ناموجود'],
  'uu.tunnel': ['Perhaps data hidden in DNS', 'شاید دادهٔ پنهان در DNS'],
  'uu.large': ['Queries for large answers', 'درخواست پاسخ‌های بزرگ'],
  'uu.sFlood': ['%r queries a minute (limit %l).', '%r درخواست در دقیقه (حد: %l).'],
  'uu.sFloodOf': ['%r queries a minute (limit %l); 95 of 100 addresses ask %o or fewer.', '%r درخواست در دقیقه (حد: %l)؛ ۹۵ آدرس از هر ۱۰۰ تا %o یا کمتر می‌پرسند.'],
  'uu.sNx': ['%r different names a minute that do not exist (limit %l), %s of its queries, under',
    '%r نام ناموجودِ متفاوت در دقیقه (حد: %l)، %s درخواست‌هایش، زیر'],
  'uu.sLong': ['%r long, different names a minute (limit %l), under', '%r نام بلند و متفاوت در دقیقه (حد: %l)، زیر'],
  'uu.sTxt': ['%r TXT or NULL queries a minute (limit %l).', '%r درخواست TXT یا NULL در دقیقه (حد: %l).'],
  'uu.sAny': ['%r ANY queries a minute (limit %l).', '%r درخواست ANY در دقیقه (حد: %l).'],
  'uu.sBig': ['The same answer of %z, %r times a minute (limit %l):', 'همان پاسخِ %z، %r بار در دقیقه (حد: %l):'],
  'uu.nowR': ['In the last minute: %r', 'در دقیقهٔ اخیر: %r'],
  'uu.sinceT': ['since %t', 'از %t'],
  'uu.know': ['Known, leave it', 'می‌شناسم، کاری نداشته باش'],
  'uu.knowHint': ['Leaves this address out of this list and of the line on the Overview. It can be undone.',
    'این آدرس را از این فهرست و از خط صفحهٔ اول کنار می‌گذارد. می‌شود برش گرداند.'],
  'uu.forget': ['Look at it again', 'دوباره نگاهش کن'],
  'uu.knownBy': ['by %u, %t', 'توسط %u، %t'],
  'uu.knownAt': ['since %t', 'از %t'],
  'uu.stillOn': ['now: %k', 'الان: %k'],
  'uu.none': ['Nothing unusual now.', 'الان چیز غیرعادی نیست.'],
  'uu.off': ['The activity log is switched off: nothing is looked at.', 'لاگ فعالیت خاموش است: چیزی نگاه نمی‌شود.'],
  'uu.disabled': ['This is switched off in the config file ([unusual] enabled).', 'این در فایل تنظیمات خاموش است ([unusual] enabled).'],
  'uu.old': ['The recorder last looked at %t.', 'ثبت‌کننده آخرین بار %t نگاه کرده.'],
  'uu.notYet': ['The recorder has not looked yet: it takes some minutes after a start.', 'ثبت‌کننده هنوز نگاه نکرده: بعد از شروع چند دقیقه طول می‌کشد.'],
  'uu.allKnown': ['Every address of the last 24 hours belongs to a known user.', 'همهٔ آدرس‌های ۲۴ ساعت اخیر مال کاربر شناخته‌شده‌اند.'],
  'uu.noneSum': ['Addresses: %n · queries: %q (%p of all)', 'آدرس: %n · درخواست: %q (%p از کل)'],
  'uu.lFlood': ['A flood: %f queries a minute or more, and %x times what 95 of 100 addresses stay under, for %m minutes.',
    'سیل: %f درخواست در دقیقه یا بیشتر، و %x برابر آنچه ۹۵ آدرس از هر ۱۰۰ تا کمتر از آن می‌پرسند، به مدت %m دقیقه.'],
  'uu.lNx': ['Names that do not exist: %n different ones a minute under one domain, and half or more of the queries (%s%).',
    'نام‌های ناموجود: %n نام متفاوت در دقیقه زیر یک دامنه، و دست‌کم %s٪ از درخواست‌ها.'],
  'uu.lLong': ['Hidden data: %a different names a minute of %b letters or more, under one domain.',
    'دادهٔ پنهان: %a نام متفاوت در دقیقه با %b حرف یا بیشتر، زیر یک دامنه.'],
  'uu.lTxt': ['Or %c TXT or NULL queries a minute.', 'یا %c درخواست TXT یا NULL در دقیقه.'],
  'uu.lAny': ['Large answers: %d ANY queries a minute.', 'پاسخ‌های بزرگ: %d درخواست ANY در دقیقه.'],
  'uu.lBig': ['Or the same answer of %z bytes or more, %g times a minute.', 'یا همان پاسخِ %z بایتی یا بزرگ‌تر، %g بار در دقیقه.'],
  'uu.lEnd': ['It ends when it stays under %e% of the limit for as long.', 'وقتی تمام می‌شود که همان مدت زیر %e٪ حد بماند.'],
  'gu.help': ['Data and connections per name are counted by the proxy, and added up here by the groups that the domain list has now. The users of a group are counted from the activity log, for 7 days at most; the biggest users of an opened group are of the last 24 hours. For diagnosis, not for accounting. Playing and downloading are told apart by name: a name whose connections carry much data each is a download, one with many small connections is play, sign-in and store pages. What lies between is unclear, unless the name itself says that it is a download. It is an estimate; an admin can overrule it for each name of an opened group.',
    'داده و اتصال هر نام را پروکسی می‌شمارد و اینجا با گروه‌های فعلی لیست دامنه‌ها جمع می‌شود. کاربران هر گروه از لاگ فعالیت شمرده می‌شوند، حداکثر برای ۷ روز؛ پرمصرف‌ترین کاربران گروهِ بازشده مال ۲۴ ساعت اخیرند. برای عیب‌یابی است، نه اکانتینگ. بازی کردن و دانلود از روی نام جدا می‌شوند: نامی که هر اتصالش دادهٔ زیادی می‌برد دانلود است، و نامی با اتصال‌های کوچک و زیاد، بازی و ورود و صفحهٔ فروشگاه. آنچه بین این دو است نامعلوم می‌ماند، مگر خود نام بگوید دانلود است. این یک تخمین است؛ مدیر می‌تواند در گروهِ بازشده برای هر نام چیز دیگری تعیین کند.'],
  'gu.what': ['What the network is used for', 'شبکه صرف چه می‌شود'],
  'gu.chart': ['Data by group over time', 'داده به تفکیک گروه در طول زمان'],
  'gu.game': ['games', 'بازی‌ها'],
  'gu.download': ['downloads and updates', 'دانلود و به‌روزرسانی'],
  'gu.other': ['something else', 'چیز دیگر'],
  'gu.unsaid': ['not said yet', 'هنوز مشخص نشده'],
  'gu.group': ['group', 'گروه'],
  'gu.kind': ['what it is', 'چیست'],
  'gu.share': ['share', 'سهم'],
  'gu.users': ['users', 'کاربر'],
  'gu.addresses': ['addresses', 'آدرس'],
  'gu.others': ['the others', 'بقیه'],
  'gu.kindOf': ['What %g is', '%g چیست'],
  'gu.sayKinds': ['Say in the table what each group is, and the shares stand here. The domain list is not changed.',
    'در جدول مشخص کن هر گروه چیست تا سهم‌ها اینجا بیاید. لیست دامنه‌ها عوض نمی‌شود.'],
  'gu.unsure': ['%n connections were at an address whose user is not certain: they are not counted among the users.',
    '%n اتصال از آدرسی بود که کاربرش قطعی نیست: جزو کاربرها شمرده نشده.'],
  'gu.bigNames': ['Biggest names', 'پرمصرف‌ترین نام‌ها'],
  'gu.bigUsers': ['Biggest users', 'پرمصرف‌ترین کاربران'],
  'gu.bigIps': ['Biggest addresses', 'پرمصرف‌ترین آدرس‌ها'],
  'gu.lastDay': ['of the last 24 hours', 'در ۲۴ ساعت اخیر'],
  'gu.noLog': ['The activity log is switched off, so nobody knows who it was.', 'لاگ فعالیت خاموش است، پس معلوم نیست چه کسی بوده.'],
  'gu.playing': ['playing', 'بازی کردن'],
  'gu.fetching': ['game downloads', 'دانلود بازی‌ها'],
  'gu.unclear': ['games, unclear which', 'بازی‌ها، نامعلوم کدام'],
  'gu.play1': ['play', 'بازی'],
  'gu.fetch1': ['download', 'دانلود'],
  'gu.unclear1': ['unclear', 'نامعلوم'],
  'gu.estimate': ['≈ is an estimate, made name by name: %d MB or more for each connection is a download, under %p MB is play.',
    '≈ تخمین است، برای هر نام جدا: از %d مگابایت برای هر اتصال به بالا دانلود است و زیر %p مگابایت بازی.'],
  'gu.two': ['play and download', 'بازی و دانلود'],
  'gu.partOf': ['Play or download: %n', 'بازی یا دانلود: %n'],
  'gu.estimated': ['estimated: %p', 'تخمین: %p'],
  'gu.asEstimated': ['as estimated', 'طبق تخمین'],
  'gu.alwaysDownload': ['always download', 'همیشه دانلود'],
  'gu.alwaysPlay': ['always play', 'همیشه بازی'],
  'gu.takeBack': ['Take back', 'برگردان'],
  'gu.byName': ['from the name', 'از روی نام'],
  'gu.partHint': ['Playing and downloading are told apart by the data of each connection. What an admin has said goes before that.', 'بازی و دانلود از روی دادهٔ هر اتصال جدا می‌شوند. آنچه مدیر گفته باشد مقدم است.'],
  'gu.downs': ['Biggest downloads through this server', 'بزرگ‌ترین دانلودها از این سرور'],
  'gu.downsHint': ['Of all groups, whatever their kind. The list only informs: nothing is changed by it.', 'از همهٔ گروه‌ها، از هر نوعی. این فهرست فقط اطلاع می‌دهد: چیزی را عوض نمی‌کند.'],
  'gu.noDowns': ['No name looks like a download in this window.', 'در این بازه هیچ نامی شبیه دانلود نیست.'],
  'gu.data': ['data', 'داده'],
  'gu.platform': ['Platform', 'پلتفرم'],
  'gu.everyPlatform': ['every platform', 'همهٔ پلتفرم‌ها'],
  'gu.noPlat': ['No group for %p had traffic in this window.', 'در این بازه هیچ گروهی برای %p ترافیک نداشت.'],
  'pl.playstation': ['PlayStation', 'پلی‌استیشن'],
  'pl.xbox': ['Xbox', 'ایکس‌باکس'],
  'pl.pc': ['PC', 'کامپیوتر'],
  'pl.mobile': ['Mobile', 'موبایل'],
  'pl.nintendo': ['Nintendo', 'نینتندو'],
  'gs.title': ['The groups of the domain list', 'گروه‌های لیست دامنه‌ها'],
  'gs.help': ['What is said here is only for the pages of this dashboard: it is kept beside its settings, and the domain list and the traffic are not touched. It stays with a group that is renamed or put into another one. A group marked as important comes first on the Overview, also without traffic. Each change is kept at once and is under History, Changes.',
    'آنچه اینجا گفته می‌شود فقط برای صفحه‌های همین داشبورد است: کنار تنظیماتش نگه داشته می‌شود و به لیست دامنه‌ها و ترافیک دست نمی‌زند. با تغییر نام یا ادغام یک گروه از بین نمی‌رود. گروه مهم در نمای کلی اول می‌آید، حتی بدون ترافیک. هر تغییر همان لحظه ذخیره می‌شود و در تاریخچه، تغییرات، هست.'],
  'gs.find': ['Find a group', 'پیدا کردن گروه'],
  'gs.count': ['%n groups, %k with a kind', '%n گروه، %k گروه با نوع مشخص'],
  'gs.group': ['name in the list', 'نام در لیست'],
  'gs.names': ['name for people', 'نام نمایشی'],
  'gs.nameFa': ['in Persian', 'به فارسی'],
  'gs.nameEn': ['in English', 'به انگلیسی'],
  'gs.rename': ['Edit name', 'ویرایش نام'],
  'gs.of': ['of %g', 'برای %g'],
  'gs.platforms': ['platforms', 'پلتفرم‌ها'],
  'gs.important': ['important', 'مهم'],
  'gs.pinHelp': ['Important: first on the Overview, and always shown there', 'مهم: در نمای کلی اول می‌آید و همیشه نشان داده می‌شود'],
  'gs.pickAll': ['Choose all that are shown', 'انتخاب همهٔ آنچه نشان داده می‌شود'],
  'gs.pick': ['Choose %g', 'انتخاب %g'],
  'gs.chosen': ['%n chosen', '%n انتخاب‌شده'],
  'gs.setKind': ['Set the kind…', 'تعیین نوع…'],
  'gs.setPlatform': ['Add or remove a platform…', 'افزودن یا برداشتن پلتفرم…'],
  'gs.pinOn': ['Mark as important', 'مهم علامت بزن'],
  'gs.pinOff': ['Not important', 'مهم نیست'],
  'gs.none': ['Choose none', 'لغو انتخاب'],
  'gs.done': ['Kept for %n groups.', 'برای %n گروه ذخیره شد.'],
  'gs.noFit': ['No group fits.', 'گروهی با این نام نیست.'],
  'gs.kinds': ['Kinds of groups', 'نوع‌های گروه'],
  'gs.kindsHint': ['Only the kind “games” is told apart into playing and downloading.', 'فقط نوع «بازی‌ها» به بازی کردن و دانلود تفکیک می‌شود.'],
  'gs.always': ['always there', 'همیشه هست'],
  'gs.groupsN': ['groups: %n', 'گروه: %n'],
  'gs.newKind': ['A new kind…', 'نوع تازه…'],
  'gs.offered': ['Or one of these, which you can change before it is kept:', 'یا یکی از این‌ها، که پیش از ذخیره می‌توانی عوضش کنی:'],
  'gs.full': ['There are %n kinds of your own, which is the most.', '%n نوع ساخته‌ای که بیشترین تعداد است.'],
  'gs.colour': ['colour', 'رنگ'],
  'gs.change': ['Change', 'تغییر'],
  'gs.remove': ['Remove', 'حذف'],
  'gs.removeAsk': ['%n groups of this kind will be “not said yet” again.', '%n گروهِ این نوع دوباره «هنوز مشخص نشده» می‌شوند.'],
  'gs.removeYes': ['Remove the kind', 'حذف نوع'],
  'gs.namesTitle': ['Names that are always download or play', 'نام‌هایی که همیشه دانلود یا بازی‌اند'],
  'gs.namesHint': ['Said in Traffic, By group, for the names of an opened group.', 'در ترافیک، «به تفکیک گروه»، برای نام‌های یک گروهِ بازشده تعیین می‌شود.'],
  'gs.noNames': ['No name is overruled: each is what its numbers say.', 'برای هیچ نامی چیزی تعیین نشده: هر کدام همان است که عددهایش می‌گویند.'],
  'gs.fileTitle': ['The same on the other servers', 'همین‌ها روی سرورهای دیگر'],
  'gs.fileHint': ['One file with all of this page. It has no secret, no user and no address in it. An import first shows what would change, and takes only groups and names that are on this server’s list. It takes no kind and no overruled name away.',
    'یک فایل با همهٔ این صفحه. رمز، کاربر و آدرسی در آن نیست. ورود فایل اول نشان می‌دهد چه عوض می‌شود، و فقط گروه‌ها و نام‌هایی را برمی‌دارد که در لیست همین سرورند. هیچ نوع و هیچ نامِ تعیین‌شده‌ای را حذف نمی‌کند.'],
  'gs.export': ['Save the file', 'ذخیرهٔ فایل'],
  'gs.import': ['Import a file…', 'ورود فایل…'],
  'gs.tooBig': ['This file is too large to be one of these.', 'این فایل بزرگ‌تر از آن است که یکی از این‌ها باشد.'],
  'gs.wouldChange': ['Would change: %n. Nothing is kept yet.', 'این‌ها عوض می‌شود: %n. هنوز چیزی ذخیره نشده.'],
  'gs.wouldNot': ['Nothing would change.', 'چیزی عوض نمی‌شود.'],
  'gs.leftOut': ['Left out, because this server’s list does not have them (%n):', 'نیامده، چون لیست این سرور آن‌ها را ندارد (%n):'],
  'gs.take': ['Keep these changes', 'ذخیرهٔ این تغییرها'],
  'gs.taken': ['The file is taken over.', 'محتوای فایل ذخیره شد.'],
  'gs.isNew': ['new', 'تازه'],
  'gs.changes': ['changed', 'تغییر کرده'],
  'gt.title': ['Tests of the games', 'آزمایش بازی‌ها'],
  'gt.help': ['Each test goes the way of a user: it asks the DNS of this server for the name and expects this server’s own address, connects to the proxy of this server with that name, and through it reaches the destination. One attempt, no sign-in, no request after the handshake. After two failures in a row it is a problem on the Overview; two successes end it. The test’s own connections are not counted as traffic. A plain TCP connection carries no name, so the proxy cannot pass it on: there the last step goes from this server directly to the destination.',
    'هر آزمایش راه یک کاربر را می‌رود: نام را از DNS این سرور می‌پرسد و انتظار آدرس خود این سرور را دارد، با همان نام به پروکسی این سرور وصل می‌شود و از راه آن به مقصد می‌رسد. یک تلاش، بدون ورود به حساب، بدون هیچ درخواستی بعد از handshake. بعد از دو شکست پشت سر هم مشکلی در صفحهٔ اول می‌شود و با دو موفقیت تمام می‌شود. اتصال‌های خود آزمایش جزو ترافیک شمرده نمی‌شوند. اتصال سادهٔ TCP نامی با خود ندارد و پروکسی نمی‌تواند ردش کند: آنجا قدم آخر مستقیم از این سرور به مقصد می‌رود.'],
  'gt.every': ['Every %m minutes, each at its own second. %n of %k are set.', 'هر %m دقیقه، هر کدام در ثانیهٔ خودش. %n از %k تنظیم شده.'],
  'gt.none': ['No test is set: nothing is tested.', 'آزمایشی تنظیم نشده: چیزی آزمایش نمی‌شود.'],
  'gt.addTitle': ['Add a test', 'افزودن آزمایش'],
  'gt.group': ['Group', 'گروه'],
  'gt.pickGroup': ['Choose a group to see its names', 'برای دیدن نام‌ها یک گروه انتخاب کن'],
  'gt.busiest': ['The busiest names of the last %n days: choose one.', 'پرترافیک‌ترین نام‌های %n روز اخیر: یکی را انتخاب کن.'],
  'gt.noNames': ['No name of this group was used in the last %n days: write one.', 'در %n روز اخیر از هیچ نام این گروه استفاده نشده: خودت بنویس.'],
  'gt.name': ['Name', 'نام'],
  'gt.label': ['Label', 'برچسب'],
  'gt.labelPh': ['for example: Game login', 'مثلاً: ورود به بازی'],
  'gt.port': ['Port', 'پورت'],
  'gt.kind': ['Kind', 'نوع'],
  'gt.tls': ['TLS handshake', 'TLS handshake'],
  'gt.tcp': ['TCP connect', 'اتصال TCP'],
  'gt.try': ['Try it once', 'یک بار امتحان کن'],
  'gt.add': ['Add', 'افزودن'],
  'gt.trying': ['Trying it…', 'در حال امتحان…'],
  'gt.works': ['It works.', 'کار می‌کند.'],
  'gt.added': ['Added: it is tested within %m minutes.', 'اضافه شد: تا %m دقیقهٔ دیگر آزمایش می‌شود.'],
  'gt.removed': ['Removed.', 'حذف شد.'],
  'gt.remove': ['Remove', 'حذف'],
  'gt.removeYes': ['Yes, remove it', 'بله، حذفش کن'],
  'gt.keep': ['Keep it', 'بماند'],
  'gt.notListed': ['no longer on the domain list', 'دیگر در لیست دامنه‌ها نیست'],
  'gt.waiting': ['waiting for its turn', 'در انتظار نوبت'],
  'gt.ok': ['OK', 'سالم'],
  'gt.once': ['failed once:', 'یک بار ناموفق:'],
  'gt.fails': ['fails since %t', 'از %t ناموفق'],
  'gt.failsAt': ['It fails at %p', 'جای خطا: %p'],
  'gt.failed': ['failed', 'ناموفق'],
  'gt.failedAt': ['failed at: %p', 'ناموفق در: %p'],
  'gt.tileOk': ['test OK, %ms', 'آزمایش سالم، %ms'],
  'gt.tileBad': ['test fails since %t', 'آزمایش از %t ناموفق'],
  'gt.tileWait': ['test: waiting for its turn', 'آزمایش: در انتظار نوبت'],
  'gt.ms': ['%n ms', '%n میلی‌ثانیه'],
  'gt.dns': ['DNS', 'DNS'],
  'gt.proxy': ['proxy', 'پروکسی'],
  'gt.far': ['destination', 'مقصد'],
  'gt.atDns': ['the DNS of this server', 'DNS این سرور'],
  'gt.atProxy': ['the proxy of this server', 'پروکسی این سرور'],
  'gt.atFar': ['the destination', 'مقصد'],
  'gt.atTunnel': ['the tunnel, or this server', 'تونل یا خود این سرور'],
  'gt.atUnsure': ['the tunnel or the destination', 'تونل یا مقصد'],
  'gt.noRun': ['No test ran in this time.', 'در این زمان آزمایشی انجام نشده.'],
  'mm.help': ['Once a day, at a quiet hour, the names that users asked for in the last 7 days are looked through: those that do not go through this server and stand next to names of the domain list, under the same site. Those that most different users asked for come first. Many names work as well directly, and some only so: add one if something does not work without it. Nothing is ever added by itself.',
    'روزی یک بار، در ساعت خلوت، نام‌هایی که کاربران در ۷ روز اخیر پرسیده‌اند بررسی می‌شوند: آن‌هایی که از این سرور رد نمی‌شوند و کنار نام‌های لیست دامنه‌ها، زیر همان سایت‌اند. نام‌هایی که کاربران متفاوتِ بیشتری پرسیده‌اند اول می‌آیند. خیلی از نام‌ها مستقیم هم کار می‌کنند و بعضی فقط مستقیم: نامی را اضافه کن که بدون آن چیزی کار نمی‌کند. هیچ چیز هرگز خودبه‌خود اضافه نمی‌شود.'],
  'mm.cannot': ['That a name is asked for does not mean that the game needs it through us: this cannot know that.', 'پرسیده‌شدن یک نام به این معنی نیست که بازی آن را از راه ما لازم دارد: این را نمی‌شود از اینجا فهمید.'],
  'mm.look': ['Look again now', 'الان دوباره بگرد'],
  'mm.looking': ['Looking through 7 days: this can take a minute.', 'در حال بررسی ۷ روز: ممکن است یک دقیقه طول بکشد.'],
  'mm.at': ['looked at %t', 'بررسی‌شده در %t'],
  'mm.never': ['It has not looked yet: it does once a day, at a quiet hour.', 'هنوز بررسی نکرده: روزی یک بار در ساعت خلوت این کار را می‌کند.'],
  'mm.none': ['No name is missing, as far as this can see.', 'تا جایی که اینجا دیده می‌شود نامی جا نمانده.'],
  'mm.off': ['The activity log is switched off: nobody knows which names are asked for.',
    'لاگ فعالیت خاموش است: معلوم نیست چه نام‌هایی پرسیده می‌شوند.'],
  'mm.users': ['users', 'کاربر'],
  'mm.either': ['users or addresses', 'کاربر یا آدرس'],
  'mm.others': ['+ %n IPs', '+ %n آدرس'],
  'mm.othersWhy': ['Addresses that no user is known for. One user may have had several of them, so they are not counted as users.',
    'آدرس‌هایی که کاربرشان معلوم نیست. شاید یک کاربر چند تا از آن‌ها را داشته، پس جزو کاربرها شمرده نمی‌شوند.'],
  'mm.addresses': ['addresses on a day', 'آدرس در یک روز'],
  'mm.asked': ['asked', 'دفعات'],
  'mm.days': ['on days', 'در روزها'],
  'mm.ofDays': ['%n of %d', '%n از %d'],
  'mm.group': ['group, and why', 'گروه و دلیل'],
  'mm.address': ['now', 'الان'],
  'mm.gets': ['gets an address', 'آدرس می‌گیرد'],
  'mm.getsNone': ['gets no address', 'آدرس نمی‌گیرد'],
  'mm.getsUnknown': ['not asked', 'پرسیده نشد'],
  'mm.add': ['Add…', 'افزودن…'],
  'mm.no': ['Not this', 'این نه'],
  'mm.gone': ['%d is not suggested again.', '%d دیگر پیشنهاد نمی‌شود.'],
  'mm.back': ['%d may be suggested again.', '%d دوباره می‌تواند پیشنهاد شود.'],
  'mm.undo': ['Undo', 'برگردان'],
  'mm.not': ['Not suggested again', 'دیگر پیشنهاد نمی‌شوند'],
  'mm.broaderHead': ['One entry in place of several', 'یک مورد به جای چند تا'],
  'mm.siteHead': ['For a whole site: be careful', 'برای کل یک سایت: با احتیاط'],
  'mm.broader': ['for %n of these names', 'به جای %n تا از این نام‌ها'],
  'mm.coversMore': ['Such an entry covers everything under it, also names that nobody has seen yet.', 'چنین موردی هر چه زیر آن باشد را می‌پوشاند، حتی نام‌هایی که هنوز کسی ندیده.'],
  'mm.coversSite': ['Such an entry covers the whole site and everything under it: often far more than the game.',
    'چنین موردی کل سایت و هر چه زیر آن است را می‌پوشاند: خیلی وقت‌ها بسیار بیشتر از بازی.'],
  'mm.addBroader': ['Add this one…', 'افزودن همین…'],
  'hc.games': ['Tests of the games', 'آزمایش بازی‌ها'],
  'hc.games?': ['The tests that are set under Settings: this server’s DNS, its proxy, and the destination behind it. A test is a problem after two failures in a row, and all right again after two successes.',
    'آزمایش‌هایی که در تنظیمات گذاشته شده: DNS این سرور، پروکسی آن و مقصد پشت آن. آزمایش بعد از دو شکست پشت سر هم مشکل حساب می‌شود و بعد از دو موفقیت دوباره سالم است.'],
  'au.unKnown': ['Unusual use: known, or not', 'مصرف غیرعادی: شناخته‌شده یا نه'],
  'au.groupSay': ['Say more about a group', 'تعیین مشخصات گروه'],
  'au.groupKinds': ['Kinds of groups', 'نوع‌های گروه'],
  'au.groupPart': ['Say whether a name is play or download', 'تعیین بازی یا دانلود بودن یک نام'],
  'au.groupExport': ['Export what is said of the groups', 'خروجی گرفتن از مشخصات گروه‌ها'],
  'au.groupImport': ['Import what is said of the groups', 'ورود مشخصات گروه‌ها'],
  'au.groupKind': ['Say what a group is', 'مشخص کردن نوع گروه'],
  'au.testTry': ['Try a game test', 'امتحان آزمایش بازی'],
  'au.testAdd': ['Add a game test', 'افزودن آزمایش بازی'],
  'au.testRemove': ['Remove a game test', 'حذف آزمایش بازی'],
  'au.missLook': ['Look for missing names', 'جستجوی نام‌های جامانده'],
  'au.missNot': ['A suggested name: not this', 'نام پیشنهادی: این نه'],
  'au.missBack': ['A suggested name: undone', 'نام پیشنهادی: برگردانده شد'],

  'ov.running': ['running', 'در حال اجرا'],
  'ov.down': ['down', 'خاموش'],
  'ov.answering': ['answering', 'پاسخ می‌دهد'],
  'ov.noAnswer': ['no answer', 'بی‌پاسخ'],
  'ov.postStart': ['up, still starting', 'روشن، در حال تکمیل'],
  'ov.notChecked': ['could not be checked', 'وضعیت نامعلوم'],
  'ov.proxyUnsure': ['Could not be checked', 'وضعیت نامعلوم'],
  'ov.lastAnswer': ['systemd last answered %w', 'آخرین جواب systemd: %w'],
  'ov.unmanaged': ['up, outside systemd', 'روشن، خارج از systemd'],
  'ov.noDns': ['no reply to a DNS query to %a', 'پرس‌وجوی DNS به %a بی‌جواب ماند'],
  'ov.lastStart': ['last start %w', 'آخرین شروع %w'],
  'ov.restarts': ['restarts: %h in 1 h, %d in 24 h', 'ری‌استارت: %h بار در ۱ ساعت، %d بار در ۲۴ ساعت'],
  'ov.whyStopped': ['Log before the last stop', 'لاگ پیش از آخرین توقف'],
  'ov.dnsdist': ['DNS (dnsdist)', 'DNS (dnsdist)'],
  'ov.list': ['Allow-list', 'لیست دامنه‌ها'],
  'ov.inEffect': ['in effect', 'اعمال شده'],
  'ov.outdated': ['not in effect yet', 'هنوز اعمال نشده'],
  'ov.unreadable': ['unreadable', 'خوانده نمی‌شود'],
  'ov.reading': ['being read', 'در حال خواندن'],
  'ov.history': ['History', 'تاریخچه'],
  'ov.act.recording': ['recording', 'در حال ثبت'],
  'ov.act.stopped': ['not recording', 'ثبت نمی‌شود'],
  'ov.actNote': ['%b, about %d days kept', '%b، حدود %d روز نگه داشته می‌شود'],
  'ov.open': ['Open', 'باز کن'],
  'dbg.inLogs':  ['In the log', 'در لاگ'],
  'lk.whoAsked': ['Who asked for it →', 'چه کسی پرسیده ←'],
  'audit.again': ['Search again →', 'دوباره بگرد ←'],
  'dbg.userHad': ['%u in the last 14 days:', '%u در ۱۴ روز گذشته:'],
  'dbg.userNone': ['had no address', 'آدرسی نداشته'],
  'dbg.userOff': ['This user has no address now, so there is nothing to watch.', 'این کاربر الان آدرسی ندارد، پس چیزی برای تماشا نیست.'],
  'traffic.user': ['%u, each address only while it was theirs, in whole steps of 5 minutes, and without the first hour after somebody else had it (a connection counts when it ends):', '%u، هر آدرس فقط در زمانی که مال خودش بوده، در گام‌های کامل ۵ دقیقه‌ای و بدون ساعت اول بعد از کاربر قبلی (هر اتصال وقتی تمام شود شمرده می‌شود):'],
  'traffic.noSnis': ['Which names a user asked for is in Logs.', 'این‌که کاربر چه نام‌هایی خواسته در لاگ‌ها هست.'],
  'ov.collecting': ['collecting', 'در حال ثبت'],
  'ov.off': ['off', 'خاموش'],
  'events.tunnel': ['Tunnel', 'تونل'],
  'events.redGames': ['Games in the red', 'بازی‌های قرمز'],
  'events.clone': ['Cloned server', 'سرور کلون‌شده'],
  'events.status': ['Server state', 'وضعیت سرور'],
  'ov.source': ['source: %s', 'منبع: %s'],
  'ov.spoof': ['Public address', 'آدرس عمومی'],
  'ov.unknown': ['unknown', 'نامعلوم'],
  'ov.peer': ['Other server', 'سرور دیگر'],
  'ov.latest': ['Latest connections', 'آخرین اتصال‌ها'],
  'ov.trafficTitle': ['Traffic', 'ترافیک'],
  'pg.title':  ['Network quality', 'کیفیت شبکه'],
  'pg.none':   ['Nothing is pinged yet. Choose up to three places, and their quality is shown here.', 'هنوز جایی پینگ نمی‌شود. تا سه مقصد انتخاب کن تا کیفیتشان اینجا نشان داده شود.'],
  'pg.noneSeen': ['Nothing is pinged on this server.', 'روی این سرور جایی پینگ نمی‌شود.'],
  'pg.choose': ['Choose targets in Settings', 'انتخاب مقصدها در تنظیمات'],
  'net.title': ['Network speed', 'سرعت شبکه'],
  'net.unit':  ['Mb/s', 'مگابیت بر ثانیه'],
  'net.now':   ['Now', 'الان'],
  'net.peak':  ['7-day peak', 'اوج ۷ روز'],
  'ov.hours':  ['The time that the charts of this page show', 'بازهٔ زمانی نمودارهای این صفحه'],
  'ov.volume': ['data volume', 'حجم داده'],
  'pg.sub':    ['ping from this server', 'پینگ از همین سرور'],
  'pg.now3':   ['Now · 3 min', 'الان · ۳ دقیقه'],
  'pg.lost3':  ['Lost · 3 min', 'گم‌شده · ۳ دقیقه'],
  'pg.lost15': ['Lost · 15 min', 'گم‌شده · ۱۵ دقیقه'],
  'pg.nowHelp': ['The median of the last three minutes that are over: what the badge, Health and the events judge.',
    'میانهٔ سه دقیقهٔ کامل آخر: همان که نشان وضعیت، سلامت و رویدادها با آن داوری می‌کنند.'],
  'pg.lossHelp': ['Lost in the last 15 minutes: what the badge, Health and the events judge. A warning ends once less than half of its limit was lost in them.',
    'گم‌شده در ۱۵ دقیقهٔ آخر: همان که نشان وضعیت، سلامت و رویدادها با آن داوری می‌کنند. هشدار وقتی تمام می‌شود که در این مدت کمتر از نصف حد آن گم شده باشد.'],
  'pg.lossFew': ['It was losing packets. Too little of the last 15 minutes has been measured yet to say whether this is over.',
    'بسته گم می‌کرد. از ۱۵ دقیقهٔ آخر هنوز آن‌قدر اندازه گرفته نشده که معلوم شود برطرف شده یا نه.'],
  'pg.lossFewBad': ['It was losing packets. Too little of the last 15 minutes has been measured yet to say whether this is still critical.',
    'بسته گم می‌کرد. از ۱۵ دقیقهٔ آخر هنوز آن‌قدر اندازه گرفته نشده که معلوم شود هنوز بحرانی است یا نه.'],
  'pg.lastKnown': ['last known, %w', 'آخرین وضعیت، %w'],
  'ch.pause': ['Dashboard off', 'داشبورد خاموش'],
  'ch.wasOff': ['Dashboard was off %w, not measured', 'داشبورد %w خاموش بود، اندازه‌گیری نشد'],
  'ch.restarted': ['Dashboard restarted %w, not measured', 'داشبورد %w ری‌استارت شد، اندازه‌گیری نشد'],
  'ch.restartedFor': ['Dashboard restarted %w, not measured for %d', 'داشبورد %w ری‌استارت شد، %d اندازه‌گیری نشد'],
  'ch.pausesMore': ['and %n more', 'و %n مورد دیگر'],
  'pg.lastAnswer': ['Newest answer: %v, %a s ago', 'تازه‌ترین جواب: %v، %a ثانیه پیش'],
  'pg.lastLost': ['Newest packet: lost, %a s ago', 'تازه‌ترین بسته: گم شد، %a ثانیه پیش'],
  'pg.noLast': ['No packet in the last 5 minutes', 'در ۵ دقیقهٔ اخیر بسته‌ای نبود'],
  'pg.median': ['Median', 'میانه'],
  'pg.over':   ['Above the top of the chart', 'بالاتر از سقف نمودار'],
  'pg.unreachable': ['Unreachable', 'در دسترس نیست'],
  'pg.targetN': ['Target %n', 'مقصد %n'],
  'pg.legend': ['every %n s · judged over 3 min', 'هر %n ثانیه · داوری روی ۳ دقیقه'],
  'ov.failAll': ['Show all %n', 'نمایش همهٔ %n مورد'],
  'ov.failFewer': ['Show the %n worst', 'فقط %n مورد بدتر'],
  'pg.avg':    ['Average', 'میانگین'],
  'pg.p95':    ['95% under', '۹۵٪ زیرِ'],
  'pg.jitter': ['Jitter', 'نوسان'],
  'pg.lost':   ['Lost', 'گم‌شده'],
  'pg.range':  ['fastest – slowest', 'سریع‌ترین – کندترین'],
  'pg.lostOf': ['%l of %s', '%l از %s'],
  'pg.normal': ['Normal', 'عادی'],
  'pg.slow':   ['Slow', 'کند'],
  'pg.verySlow': ['Very slow', 'خیلی کند'],
  'pg.losing': ['Losing packets', 'بسته گم می‌شود'],
  'pg.down':   ['No answer', 'بی‌پاسخ'],
  'pg.critical': ['Critical', 'بحرانی'],
  'pg.lostKey': ['Packets lost', 'بستهٔ گم‌شده'],
  'pg.waiting': ['Waiting for the first minutes', 'منتظر دقیقه‌های اول'],
  'pg.silent': ['Waiting for an answer', 'منتظر جواب'],
  'pg.setTitle': ['Network quality (Ping)', 'کیفیت شبکه (پینگ)'],
  'pg.setHelp': ['Up to three places this server pings all the time. They get a chart on the Overview, and an event when a problem lasts three minutes.',
    'تا سه مقصد که این سرور همیشه پینگ می‌کند. نمودارشان در نمای کلی می‌آید و اگر مشکلی سه دقیقه بماند، رویداد ثبت می‌شود.'],
  'pg.enable': ['Ping this target', 'این مقصد پینگ شود'],
  'pg.label':  ['Label', 'نام'],
  'pg.ph1':    ['Tunnel exit', 'خروجی تونل'],
  'pg.ph2':    ['Upstream DNS', 'DNS بالادستی'],
  'pg.ph3':    ['Game server', 'سرور بازی'],
  'pg.target': ['Address or hostname', 'آدرس یا نام دامنه'],
  'pg.targetPh': ['IP or hostname', 'آدرس IP یا نام دامنه'],
  'pg.method': ['Method', 'روش'],
  'pg.icmp':   ['Ping (ICMP)', 'پینگ (ICMP)'],
  'pg.tcp':    ['TCP connect', 'اتصال TCP'],
  'pg.port':   ['Port', 'پورت'],
  'pg.source': ['Sent from', 'از آدرسِ'],
  'pg.auto':   ['Automatic', 'خودکار'],
  'pg.latency': ['Latency (ms)', 'تأخیر (میلی‌ثانیه)'],
  'pg.okMs':   ['Normal up to, ms', 'عادی تا، میلی‌ثانیه'],
  'pg.warnMs': ['Warning up to, ms', 'هشدار تا، میلی‌ثانیه'],
  'pg.lossPct': ['Loss (%)', 'گم‌شده (٪)'],
  'pg.lossWarn': ['Loss: warning from, %', 'گم‌شدن: هشدار از، درصد'],
  'pg.lossBad': ['Loss: critical from, %', 'گم‌شدن: بحرانی از، درصد'],
  'pg.test':   ['Test now', 'الان تست کن'],
  'pg.testing': ['Sending four packets…', 'در حال فرستادن چهار بسته…'],
  'pg.answered': ['%n of %s answered, %a on average, jitter %j.', '%n از %s جواب آمد، میانگین %a، نوسان %j.'],
  'pg.use':    ['Use %o / %w ms for this distance', 'برای این فاصله %o / %w میلی‌ثانیه بگذار'],
  'pg.every':  ['Ping every', 'پینگ هر'],
  'pg.everyUnit': ['seconds (5 to 60), to every target', 'ثانیه (۵ تا ۶۰)، به هر مقصد'],
  'pg.everyHelp': ['Slow, or no answer at all: reported after 3 minutes (4 at 60 s). Lost packets are counted over the last 15 minutes: at 5 or 10 s a loss of 10% is reported in about 5 to 7 minutes; at 60 s only 15 packets are sent in that time, so a loss below about 25% may not be reported at all. A loss is over once less than half of its limit was lost in the last 15 minutes.',
    'کند یا کاملاً بی‌جواب: پس از ۳ دقیقه گزارش می‌شود (در ۶۰ ثانیه پس از ۴ دقیقه). بستهٔ گم‌شده روی ۱۵ دقیقهٔ آخر شمرده می‌شود: در فاصلهٔ ۵ یا ۱۰ ثانیه گم‌شدنِ ۱۰٪ در حدود ۵ تا ۷ دقیقه گزارش می‌شود؛ در ۶۰ ثانیه در این مدت فقط ۱۵ بسته فرستاده می‌شود، پس گم‌شدنِ کمتر از حدود ۲۵٪ شاید اصلاً گزارش نشود. گم‌شدن وقتی تمام‌شده حساب می‌شود که در ۱۵ دقیقهٔ آخر کمتر از نصف حد آن گم شده باشد.'],
  'pg.cost':   ['About %d small packets a day in all.', 'روی هم حدود %d بستهٔ کوچک در روز.'],
  'hc.ping':   ['Network quality', 'کیفیت شبکه'],
  'hc.ping?':  ['The ping targets of Settings: how long they take to answer, and how many packets are lost.',
    'مقصدهای پینگِ تنظیمات: چقدر طول می‌کشد جواب بدهند و چند بسته گم می‌شود.'],
  'ov.failShare': ['Share failed', 'سهم ناموفق'],
  'ch.table': ['Show as a table', 'نمایش به‌صورت جدول'],
  'ov.partial': ['still filling', 'در حال تکمیل'],
  'ov.seeAll': ['See all', 'همه'],
  'ov.seeInFeed': ['Show in live feed', 'نمایش در فید زنده'],
  'ov.clientsTitle': ['Busiest clients', 'پرترافیک‌ترین کلاینت‌ها'],
  'ov.usersTitle': ['Busiest users', 'پرترافیک‌ترین کاربران'],
  'ov.debugClient': ['Debug this client', 'عیب‌یابی این کلاینت'],

  'sv.stale': ['Stale config.', 'کانفیگ قدیمی.'],
  'sv.staleExtra': [
    'sniproxy reads its config only at startup, so the file on disk can look ' +
    'correct while the old routing table is still live.',
    'sniproxy کانفیگش را فقط در زمان شروع می‌خواند، پس فایل روی دیسک ' +
    'می‌تواند درست به نظر برسد در حالی که جدول مسیریابی قدیمی هنوز فعال است.'],
  'sv.suffixes': ['%n suffixes', '%n پسوند'],
  'sv.dupInvalid': ['%d duplicate and %i invalid line(s) in %p',
                    '%d خط تکراری و %i خط نامعتبر در %p'],

  /* settings */
  'set.keepAsk':  ['Keep these settings?', 'این تنظیمات بماند؟'],
  'set.keepWhy':  ['%u changed who may open the dashboard. Without an answer the old settings come back in %s.',
                   '%u راه دسترسی به داشبورد را عوض کرد. اگر جوابی نرسد، تنظیمات قبلی تا %s دیگر برمی‌گردد.'],
  'set.keep':     ['Keep', 'بماند'],
  'set.undo':     ['Undo', 'برگردان'],
  'set.kept':     ['The new settings stay.', 'تنظیمات جدید ماند.'],
  'set.undone':   ['The old settings are back.', 'تنظیمات قبلی برگشت.'],
  'set.wentBack': ['Nobody confirmed the change in time, so the old settings are back.',
                   'کسی به‌موقع تأیید نکرد، پس تنظیمات قبلی برگشت.'],
  'set.keptBy':   ['%u kept the new settings.', '%u تنظیمات جدید را نگه داشت.'],
  'set.undoneBy': ['%u undid the change: the old settings are back.', '%u تغییر را برگرداند: تنظیمات قبلی برگشت.'],
  'set.fwTitle':  ['Firewall (ufw)', 'فایروال (ufw)'],
  'set.fwActive': ['ufw is on. The dashboard\'s own rules (comment smartdns-dashboard):',
                   'ufw روشن است. قانون‌های خود داشبورد (با توضیح smartdns-dashboard):'],
  'set.fwNone':   ['none', 'هیچ'],
  'set.fwOff':    ['ufw is off: the dashboard adds no rule.', 'ufw خاموش است: داشبورد قانونی اضافه نمی‌کند.'],
  'set.fwMissing': ['ufw is not installed: the dashboard adds no rule.', 'ufw نصب نیست: داشبورد قانونی اضافه نمی‌کند.'],
  'set.fwUnknown': ['ufw did not answer: its rules are not known.', 'ufw جواب نداد: قانون‌هایش معلوم نیست.'],
  'set.fwRule':   ['port %p from %s', 'پورت %p از %s'],
  'set.fwHidden': ['Warnings about the rules, shown to an admin only: %n', 'هشدار دربارهٔ قانون‌ها که فقط مدیر می‌بیند: %n'],
  'set.fwFailed': ['Could not change: %e', 'تغییر داده نشد: %e'],
  'set.urlsTitle': ['It should open at', 'باید از این نشانی‌ها باز شود'],
  'set.accessTitle': ['Access', 'دسترسی'],
  'set.listen':   ['Listen on', 'گوش دادن روی'],
  'set.listenLocal': ['only this machine', 'فقط همین ماشین'],
  'set.listenAll': ['all interfaces', 'همهٔ رابط‌ها'],
  'set.listenOne': ['only this address', 'فقط همین آدرس'],
  'set.port':     ['Port', 'پورت'],
  'set.allow':    ['Allowed addresses', 'آدرس‌های مجاز'],
  'set.allowPh':  ['everybody', 'همه'],
  'set.allowHelp': ['Optional. Addresses or networks (CIDR); everybody else is refused. 127.0.0.1 is always allowed.',
    'اختیاری. آدرس یا شبکه (CIDR)؛ بقیه رد می‌شوند. ‎127.0.0.1‎ همیشه مجاز است.'],
  'set.proxy':    ['Trusted proxy', 'پروکسی مورد اعتماد'],
  'set.proxyPh':  ['none', 'ندارد'],
  'set.proxyHelp': ['Optional. The address of your nginx server: it is believed when it says who the client is.',
    'اختیاری. آدرس سرور nginx خودت: وقتی می‌گوید کلاینت کیست، حرفش پذیرفته می‌شود.'],
  'set.plain':    ['Plain HTTP: the password crosses the network unencrypted. Use it behind your own proxy or on a private network.',
    'HTTP ساده: رمز بدون رمزنگاری از شبکه رد می‌شود. آن را پشت پروکسی خودت یا روی یک شبکهٔ خصوصی استفاده کن.'],
  'set.you':      ['You are connected from %ip.', 'تو از %ip وصلی.'],
  'set.restarting': ['The dashboard restarts. This page comes back by itself in a few seconds.',
    'داشبورد دوباره راه‌اندازی می‌شود. این صفحه تا چند ثانیهٔ دیگر خودش برمی‌گردد.'],
  'set.movedTo':  ['The dashboard restarts. Open it here and press Keep:', 'داشبورد دوباره راه‌اندازی می‌شود. اینجا بازش کن و «بماند» را بزن:'],
  'set.movedTunnel': ['Through a tunnel:', 'از راه تونل:'],
  'set.discard':  ['Discard', 'صرف‌نظر'],
  'set.cancel':   ['Cancel', 'انصراف'],
  'set.peerOut':  ['Nothing is saved yet. Press Save again to save it like this.', 'هنوز چیزی ذخیره نشده. برای ذخیره به همین شکل، دوباره «ذخیره» را بزن.'],
  'set.lockTitle': ['You lock yourself out.', 'راه خودت را می‌بندی.'],
  'set.lockOut':  ['The dashboard will not answer %ip any more, the address you are connected from.',
                   'داشبورد دیگر به %ip جواب نمی‌دهد؛ همان آدرسی که از آن وصلی.'],
  'set.idTitle':  ['This server', 'این سرور'],
  'set.name':     ['Name', 'نام'],
  'set.publicIp': ['Public IP', 'IP عمومی'],
  'set.localIp':  ['Local IP', 'IP داخلی'],
  'set.nowUsed':  ['in use', 'فعلی'],
  'set.detected': ['detected', 'تشخیص‌داده‌شده'],
  'set.auto':     ['Detect again…', 'تشخیص دوباره…'],
  'set.autoAlready': ['All three are detected already; nothing is fixed in the config.',
                   'هر سه همین حالا خودکار تشخیص داده می‌شوند و چیزی در تنظیمات ثابت نشده.'],
  'set.autoChanges': ['%n of them would change. From then on they are detected at every start.',
                   '%n مورد عوض می‌شود. از آن پس در هر شروع خودکار تشخیص داده می‌شوند.'],
  'set.autoSame': ['The values stay the same, but are detected at every start from then on.',
                   'مقدارها همان می‌مانند، ولی از آن پس در هر شروع خودکار تشخیص داده می‌شوند.'],
  'set.autoGo':   ['Use the detected values', 'استفاده از مقدارهای تشخیص‌داده‌شده'],
  'set.accept':   ['This is the same server: accept', 'همان سرور است: بپذیر'],
  'set.newIdentity': ['If this is a copy of another server, give it an identity of its own on the command line. That erases the history and sets a new password:',
                   'اگر این کپی سرور دیگری است، از خط فرمان هویت جدا به آن بده. این کار تاریخچه را پاک می‌کند و رمز تازه می‌سازد:'],
  'set.save':     ['Save', 'ذخیره'],
  'set.saved':    ['Saved.', 'ذخیره شد.'],
  'set.peerTitle': ['The other server', 'سرور دیگر'],
  'set.peerOn':   ['There is a second server with the same list', 'سرور دومی با همین لیست هست'],
  'set.peerHost': ['Address or hostname', 'آدرس یا نام میزبان'],
  'set.peerTest': ['Test the connection', 'آزمایش اتصال'],
  'set.peerTesting': ['connecting…', 'در حال اتصال…'],
  'set.peerSsh':  ['Connects as %u on port %p with %k. Those are set in the config file.',
                   'با کاربر %u روی پورت %p و %k وصل می‌شود. این‌ها در فایل تنظیمات تعیین می‌شوند.'],
  'set.peerKey':  ['the configured key', 'کلید تنظیم‌شده'],
  'set.peerNoKey': ['the default key of root', 'کلید پیش‌فرض root'],
  'set.peerUntested': ['Not tested yet. “Apply to both servers” needs a working connection and version %v or newer over there.',
                   'هنوز آزمایش نشده. «اعمال روی هر دو سرور» اتصال سالم و نسخهٔ %v یا تازه‌تر در آن سرور می‌خواهد.'],
  'set.peerOk':   ['Connected, version %v, %a', 'وصل شد، نسخهٔ %v، %a'],
  'set.peerFailed': ['Could not connect %a: %w', 'وصل نشد، %a: %w'],
  'set.peerUnfit': ['Tested %a: %w', 'آزمایش شد، %a: %w'],
  'set.peerOld':  ['Longer than 10 minutes ago: “Apply to both servers” tests again before it writes.',
                   'بیش از ۱۰ دقیقه پیش: «اعمال روی هر دو سرور» پیش از نوشتن دوباره آزمایش می‌کند.'],
  'set.peerAutoFailed': ['The connection could not be tested: %w', 'اتصال آزمایش نشد: %w'],
  'set.peerApi':  ['Paired: the two talk through the signed API (%s, port %p), not SSH. Paired with %n (%h, %i) on %d.',
                   'جفت شده: دو سرور از راه API امضاشده (%s، پورت %p) با هم حرف می‌زنند، نه SSH. جفت با %n (%h، %i) در %d.'],
  'set.peerSshHint': ['Not paired, so this server uses SSH as root to reach the other one. Pair the two to stop using SSH.',
                   'جفت نشده، پس این سرور برای رسیدن به سرور دیگر از SSH با root استفاده می‌کند. دو سرور را جفت کن تا SSH دیگر لازم نباشد.'],
  'set.peerApiUntested': ['Not tested yet. “Apply to both servers” needs a successful test and version %v or newer over there.',
                   'هنوز آزمایش نشده. «اعمال روی هر دو سرور» یک آزمایش موفق و نسخهٔ %v یا تازه‌تر در آن سرور می‌خواهد.'],
  'set.pairTitle': ['Pair the two dashboards', 'جفت کردن دو داشبورد'],
  'set.peerMovedPending': [
    '%n does not know yet that this dashboard now answers on %s port %p. It is told once a minute until it answers; the pairing stays.',
    '%n هنوز نمی‌داند که این داشبورد اکنون روی %s پورت %p جواب می‌دهد. هر دقیقه دوباره به آن گفته می‌شود تا جواب بدهد؛ جفت‌شدن سر جایش می‌ماند.'],
  'set.pairHelp': ['Paired, the two dashboards ask each other through a small signed API on the port they already use, instead of SSH as root. Do it once, after both run version 1.6.0: on one server show a pairing secret, on the other enter that server\'s address, port and secret.',
                   'وقتی جفت شوند، دو داشبورد از راه یک API کوچک و امضاشده روی همان پورتی که دارند از هم می‌پرسند، نه با SSH و root. یک بار انجامش بده، وقتی هر دو نسخهٔ 1.6.0 را دارند: روی یک سرور رمز جفت‌شدن را نشان بده و روی دیگری آدرس، پورت و رمز آن سرور را وارد کن.'],
  'set.pairHere': ['On the first server', 'روی سرور اول'],
  'set.pairThere': ['On the second server', 'روی سرور دوم'],
  'set.pairOffer': ['Show a pairing secret', 'نشان دادن رمز جفت‌شدن'],
  'set.pairWithdraw': ['Withdraw it', 'پس گرفتن'],
  'set.pairOffered': ['Enter these on the other server before %t. The secret is shown only now and is never logged.',
                   'این‌ها را پیش از %t روی سرور دیگر وارد کن. رمز فقط همین حالا نشان داده می‌شود و هیچ‌جا ثبت نمی‌شود.'],
  'set.pairOpen': ['A pairing secret is open until %t.', 'یک رمز جفت‌شدن تا %t باز است.'],
  'set.pairAddress': ['Address', 'آدرس'],
  'set.pairHost': ['The first server\'s local address', 'آدرس محلی سرور اول'],
  'set.pairPort': ['Port', 'پورت'],
  'set.pairSecret': ['Secret', 'رمز'],
  'set.pairGo':   ['Pair', 'جفت کن'],
  'set.pairDone': ['Paired with %n.', 'با %n جفت شد.'],
  'set.unpair':   ['Unpair', 'برداشتن جفت'],
  'set.unpairAsk': ['Unpair from %n? The two then use SSH again, if it is set up, and the other server has to be unpaired too.',
                   'جفت با %n برداشته شود؟ آن‌وقت دو سرور دوباره از SSH استفاده می‌کنند، اگر تنظیم شده باشد، و سرور دیگر را هم باید از جفت درآورد.'],
  'set.roleTitle': ['What this server is for', 'کار این سرور'],
  'set.roleHelp': ['The health checks expect something else of each kind.', 'بررسی‌های سلامت از هر نوع انتظار دیگری دارند.'],
  'set.roleDns':  ['DNS: clients use it as their DNS server', 'DNS: کلاینت‌ها آن را به‌عنوان DNS دارند'],
  'set.rolePsn':  ['DNS, and PSN goes directly', 'DNS، و PSN مستقیم می‌رود'],
  'set.roleHeavy': ['Proxy only: nobody uses its DNS, so DNS is not checked', 'فقط پروکسی: کسی از DNS آن استفاده نمی‌کند، پس DNS بررسی نمی‌شود'],
  'set.roleOff':  ['The health checks are switched off in the config file ([health] enabled).', 'بررسی‌های سلامت در فایل تنظیمات خاموش‌اند ([health] enabled).'],

  /* health */
  'hc.last':      ['Last full run %w (%a ago)', 'آخرین اجرای کامل %w (%a پیش)'],
  'hc.ago':       ['%a ago', '%a پیش'],
  'hc.deviations': ['%n deviations', '%n مغایرت'],
  'hc.problems':  ['%n problems', '%n مشکل'],
  'hc.help':      ['The checks run by themselves and only read: nothing is changed or restarted. A command shown here is for you to run.',
                   'بررسی‌ها خودشان اجرا می‌شوند و فقط می‌خوانند: چیزی تغییر نمی‌کند و ری‌استارت نمی‌شود. دستورهایی که اینجا می‌بینی را خودت اجرا می‌کنی.'],
  'hc.now':       ['Check now', 'الان بررسی کن'],
  'hc.running':   ['Checking…', 'در حال بررسی…'],
  'hc.wait':      ['Once a minute', 'دقیقه‌ای یک بار'],
  'hc.none':      ['No results yet. The first checks run about half a minute after the start.',
                   'هنوز نتیجه‌ای نیست. اولین بررسی‌ها حدود نیم دقیقه بعد از شروع اجرا می‌شوند.'],
  'hc.off':       ['The health checks are switched off ([health] enabled).', 'بررسی‌های سلامت خاموش‌اند ([health] enabled).'],
  'hc.every':     ['Runs every %m minutes, last at %w.', 'هر %m دقیقه اجرا می‌شود، آخرین بار %w.'],
  'hc.waiting':   ['One failure can be chance: it becomes an event if the next run finds it too.',
                   'یک بار خطا می‌تواند اتفاقی باشد: اگر اجرای بعدی هم ببیندش، رویداد می‌شود.'],
  'hc.fix':       ['What to run on the server:', 'روی سرور اجرا کن:'],
  'hc.whyStop':   ['What was logged before %u stopped?', 'قبل از توقف %u چه ثبت شده؟'],
  'hc.ok':        ['OK', 'سالم'],
  'hc.warn':      ['Warning', 'هشدار'],
  'hc.bad':       ['Problem', 'خراب'],
  'hc.idle':      ['Not checked', 'بررسی نمی‌شود'],
  'hc.unknown':   ['Unknown', 'نامعلوم'],
  'hc.services':  ['Services', 'سرویس‌ها'],
  'hc.services?': ['Asks systemd whether dnsdist, unbound, sniproxy and sniproxy-extra run, and the journal how often they were started.',
                   'از systemd می‌پرسد dnsdist، unbound، sniproxy و sniproxy-extra اجرا هستند یا نه، و از ژورنال که چند بار راه افتاده‌اند.'],
  'hc.dns':       ['DNS', 'DNS'],
  'hc.dns?':      ['Asks this server for five names that no cache can know, and for one that must get its own address.',
                   'از همین سرور پنج اسم می‌پرسد که در هیچ کشی نیست، و یکی که باید آدرس خود سرور را بگیرد.'],
  'hc.psn':       ['PSN directly', 'PSN مستقیم'],
  'hc.psn?':      ['Asks for a PSN name, which must not get the address of this server.',
                   'یک اسم PSN می‌پرسد که نباید آدرس این سرور را بگیرد.'],
  'hc.relay':     ['Relay and direct rules', 'قانون‌های رله و مسیر مستقیم'],
  'hc.relay?':    ['Runs setup-udp-relay.sh --check, which compares the rules and applies nothing.',
                   'دستور setup-udp-relay.sh --check را اجرا می‌کند که قانون‌ها را مقایسه می‌کند و چیزی اعمال نمی‌کند.'],
  'hc.timers':    ['Timers', 'تایمرها'],
  'hc.timers?':   ['Asks systemd which timers are on. Only those on the list in the config may be.',
                   'از systemd می‌پرسد کدام تایمرها روشن‌اند. فقط تایمرهای لیست تنظیمات مجازند.'],
  'hc.unbound':   ['unbound settings', 'تنظیمات unbound'],
  'hc.unbound?':  ['Asks unbound what it uses now (forwarders, client timeout), and looks for the Quad9 file and the provider file in its config. Runs again as soon as a config file changes.',
                   'از خود unbound می‌پرسد الان چه چیزی به کار می‌برد (سرورهای بالادستی، مهلت پاسخ به کلاینت) و در تنظیماتش دنبال فایل Quad9 و فایل ارائه‌دهنده می‌گردد. با تغییر هر فایل تنظیمات دوباره اجرا می‌شود.'],
  'hc.unboundStats': ['unbound load', 'فشار روی unbound'],
  'hc.unboundStats?': ['How many answers were late or dropped in the last ten minutes, and how full the queue is. Reads the counters without resetting them.',
    'چند جواب در ده دقیقهٔ گذشته دیر رسیده یا رها شده، و صف چقدر پر است. شمارنده‌ها را می‌خواند و صفرشان نمی‌کند.'],
  'hc.exit':      ['Exit addresses', 'آدرس‌های خروجی'],
  'hc.exit?':     ['Asks two public sites, and one at Google, from which address this server reaches them.',
                   'از دو سایت عمومی و یکی در گوگل می‌پرسد این سرور با چه آدرسی به آن‌ها می‌رسد.'],
  'hc.sniproxy':  ['sniproxy errors', 'خطاهای sniproxy'],
  'hc.sniproxy?': ['Counts the new lines in the error logs of the last five minutes, by kind.',
                   'خط‌های تازهٔ لاگ خطا در پنج دقیقهٔ گذشته را به تفکیک نوع می‌شمارد.'],
  'hc.server':    ['Server resources', 'منابع سرور'],
  'hc.server?':   ['Processor, memory, disks and the kernel’s connection table.', 'پردازنده، حافظه، دیسک‌ها و جدول اتصال‌های کرنل.'],
  'hc.names?':    ['Whether the names of the users still come from the other system. Without them for 30 minutes, or with clocks more than 60 seconds apart, a name on the page may be the wrong one. See Settings → Other systems.',
    'این‌که نام کاربرها هنوز از آن سیستم می‌آید یا نه. اگر ۳۰ دقیقه نیاید، یا دو ساعت بیش از ۶۰ ثانیه فرق داشته باشند، شاید نامی که می‌بینی درست نباشد. تنظیمات ← سیستم‌های دیگر را ببین.'],
  'hc.dashboard': ['This dashboard', 'همین داشبورد'],
  'hc.dashboard?': ['What it uses of the processor time and memory that systemd allows it. DNS comes first: the dashboard gets only the processor time that nothing else wants, so on a server whose processors are full it answers slowly or not at all. To give it a small share until it restarts, as root:%wOn Ubuntu 22.04:%u',
                    'چقدر از پردازنده و حافظه‌ای را که systemd به آن داده مصرف می‌کند. DNS اول است: داشبورد فقط وقتی از پردازنده سهم می‌گیرد که هیچ برنامهٔ دیگری آن را نخواهد؛ پس روی سروری که پردازنده‌اش پر است دیر جواب می‌دهد یا اصلاً جواب نمی‌دهد. برای این‌که تا ری‌استارت بعدی‌اش سهم کوچکی بگیرد، با کاربر root:%wدر اوبونتو 22.04:%u'],
  'hc.kernel':    ['Kernel log', 'لاگ کرنل'],
  'hc.kernel?':   ['Looks for a lack of memory and a full connection table in the last 24 hours.',
                   'در ۲۴ ساعت گذشته دنبال کمبود حافظه و جدول اتصال پر می‌گردد.'],
  'hc.logs':      ['Log files', 'فایل‌های لاگ'],
  'hc.activity':  ['Activity log', 'لاگ فعالیت'],
  'hc.open':      ['Open %p →', 'باز کردن %p ←'],
  'hc.activity?': ['Whether the activity log records, how much disk it takes, and how long that lasts. The details are in Logs.',
    'این‌که لاگ فعالیت ثبت می‌کند، چقدر دیسک گرفته و تا کی کافی است. جزئیات در لاگ‌ها.'],
  'hc.logs?':     ['The size of /var/log, and how fast it grows.', 'حجم \u2066/var/log\u2069 و سرعت بزرگ‌شدنش.'],
  'hc.warnings':  ['dnsdist and unbound warnings', 'هشدارهای dnsdist و unbound'],
  'hc.warnings?': ['Looks in the journal for a warning that keeps coming back, and for many different domains that could not be resolved at the same time.',
    'در ژورنال دنبال هشداری می‌گردد که مدام تکرار شود، و دنبال دامنه‌های مختلف زیادی که هم‌زمان پیدا نشده‌اند.'],

  /* resource charts */
  'res.span':     ['The time that the charts show', 'بازهٔ زمانی نمودارها'],
  'res.cpu':      ['Processor', 'پردازنده'],
  'res.load':     ['Load (%n cores)', 'بار (%n هسته)'],
  'res.mem':      ['Memory', 'حافظه'],
  'res.swap':     ['Swap', 'سواپ'],
  'res.disk':     ['Disk', 'دیسک'],
  'res.conntrack': ['Connection table', 'جدول اتصال‌ها'],
  'res.net':      ['Network speed, Mb/s', 'سرعت شبکه، مگابیت بر ثانیه'],
  'res.rx':       ['received', 'دریافت'],
  'res.tx':       ['sent', 'ارسال'],
  'res.selfCpu':  ['Dashboard: CPU of its quota', 'داشبورد: پردازنده از سهمش'],
  'res.selfCpuFree': ['Dashboard: CPU of one core', 'داشبورد: پردازنده از یک هسته'],
  'res.selfMem':  ['Dashboard: memory of its limit', 'داشبورد: حافظه از سقفش'],
  'res.selfMemFree': ['Dashboard: memory', 'داشبورد: حافظه'],
  'res.db':       ['Dashboard: history file', 'داشبورد: فایل تاریخچه'],
  'res.peak':     ['7-day peak %v', 'اوج ۷ روز: %v'],
  'res.none':     ['Not known on this server.', 'روی این سرور معلوم نیست.'],
  'res.wait':     ['The first samples come within two minutes.', 'اولین نمونه‌ها تا دو دقیقهٔ دیگر می‌آیند.'],
  'res.short':    ['Without the history database only the last hours are kept.', 'بدون پایگاه دادهٔ تاریخچه فقط چند ساعت آخر نگه داشته می‌شود.'],

  'upd.title':    ['Version', 'نسخه'],
  'upd.checkNow': ['Check for an update', 'بررسی به‌روزرسانی'],
  'upd.looking':  ['looking at the published releases…', 'در حال دیدن نسخه‌های منتشرشده…'],
  'upd.current':  ['Installed', 'نصب‌شده'],
  'upd.latest':   ['Latest release', 'آخرین نسخه'],
  'upd.none':     ['This is the latest release.', 'همین آخرین نسخه است.'],
  'upd.noAnswer': ['It is not known whether there is a newer version, because the releases could not be read:',
                   'معلوم نیست نسخهٔ تازه‌تری هست یا نه، چون لیست نسخه‌ها خوانده نشد:'],
  'upd.checked':  ['last looked: %w', 'آخرین بررسی: %w'],
  'upd.how':      ['It takes a few minutes. The dashboard is away only for some seconds of them.',
                   'چند دقیقه طول می‌کشد. داشبورد فقط چند ثانیه از آن در دسترس نیست.'],
  'upd.howMore':  ['It is away while the new version starts, which is then watched for a minute. Until all is over, changes of the domain list, of who may connect and of the activity log are refused. DNS and the proxy are not touched. Config, password and history stay. The new version first checks config.ini: if it does not take it, nothing is changed. If it does not answer or keep running, the old one comes back by itself.',
                   'وقتی نسخهٔ تازه راه می‌افتد در دسترس نیست؛ بعد آن نسخه یک دقیقه زیر نظر است. تا همه تمام شود، تغییر لیست دامنه‌ها، تغییر این‌که چه کسی می‌تواند وصل شود و تغییر لاگ فعالیت پذیرفته نمی‌شود. به DNS و پراکسی دست زده نمی‌شود. تنظیمات، رمز و تاریخچه می‌مانند. نسخهٔ تازه اول config.ini را بررسی می‌کند: اگر آن را قبول نکند، چیزی تغییر نمی‌کند. اگر جواب ندهد یا در حال اجرا نماند، نسخهٔ قبلی خودش برمی‌گردد.'],
  'upd.go':       ['Update to %v', 'به‌روزرسانی به %v'],
  'upd.running':  ['Updating to %v:', 'در حال به‌روزرسانی به %v:'],
  'upd.goesOn':   ['It goes on if this page is closed.', 'با بستن این صفحه هم ادامه پیدا می‌کند.'],
  'upd.start':    ['starting', 'در حال شروع'],
  'upd.download': ['downloading and checking', 'دانلود و بررسی'],
  'upd.backup':   ['keeping a copy of the version that runs now', 'نگه داشتن یک کپی از نسخهٔ فعلی'],
  'upd.install':  ['installing', 'نصب'],
  'upd.check':    ['waiting for the new version to answer', 'انتظار برای جواب نسخهٔ تازه'],
  'upd.watch':    ['watching the new version for a minute: it is kept only if it keeps running and answering', 'نسخهٔ تازه یک دقیقه زیر نظر است: فقط اگر اجرا بماند و جواب بدهد نگه داشته می‌شود'],
  'upd.rollback': ['putting the previous version back', 'برگرداندن نسخهٔ قبلی'],
  'upd.log':      ['Details', 'جزئیات'],
  'upd.ok':       ['Updated from %o to %v.', 'از %o به %v به‌روز شد.'],
  'upd.failed':   ['The update to %v stopped. Nothing was changed: %o is still installed.',
                   'به‌روزرسانی به %v متوقف شد. چیزی تغییر نکرد: %o همچنان نصب است.'],
  'upd.rolledBack': ['The update to %v failed. The version before, %o, is running again.',
                   'به‌روزرسانی به %v شکست خورد. نسخهٔ قبلی، %o، دوباره در حال اجراست.'],
  'upd.broken':   ['The update to %v failed, and the previous version could not be put back completely.',
                   'به‌روزرسانی به %v شکست خورد و نسخهٔ قبلی هم کامل برنگشت.'],
  'upd.interrupted': ['The update to %v was interrupted.', 'به‌روزرسانی به %v نیمه‌کاره ماند.'],
  /* 1.9.1: what used to be asked of the server at every load */
  'peer.pasteHint': ['Run this on the other server and paste the whole output:\n    cat /etc/smartdns/domains.txt',
                     'این را روی سرور دیگر اجرا کن و تمام خروجی را اینجا بچسبان:\n    cat /etc/smartdns/domains.txt'],
  /* 1.9.2: one way for every panel, and no English left in the Persian page */
  'bk.countOne':  ['1 backup in %d', '۱ پشتیبان در %d'],
  'chg.done':     ['Done', 'انجام شد'],
  'lk.name':      ['Name', 'نام'],
  'lk.empty':     ['Type a name and press Check: it says whether this server proxies it, what this server answers for it, and which entries of the list cover it.',
                   'یک نام بنویس و «بررسی» را بزن: می‌گوید این سرور آن را پروکسی می‌کند یا نه، این سرور برایش چه جوابی می‌دهد و کدام ورودی‌های لیست آن را پوشش می‌دهند.'],
  'pw.waiting':   ['Asking whether a capture can run here…', 'در حال پرسیدن این‌که ضبط این‌جا ممکن است یا نه…'],
  'logs.journal': ['journal of %u', 'ژورنال %u'],
  'hc.loading':   ['Reading the results of the checks…', 'در حال خواندن نتیجهٔ بررسی‌ها…'],
  'res.loading':  ['Reading the samples…', 'در حال خواندن نمونه‌ها…'],
  'set.loadFailed': ['The settings could not be read: %e', 'تنظیمات خوانده نشد: %e'],
  'au.add':       ['Add', 'افزودن'],
  'au.disable':   ['Disable', 'غیرفعال کردن'],
  'au.enable':    ['Enable', 'فعال کردن'],
  'au.dedupe':    ['Remove duplicates', 'حذف تکراری‌ها'],
  'au.redundant': ['Comment out covered entries', 'توضیح کردن ورودی‌های پوشش‌داده‌شده'],
  'au.groupOff':  ['Turn a group off', 'خاموش کردن یک گروه'],
  'au.groupOn':   ['Turn a group on', 'روشن کردن یک گروه'],
  'au.rename':    ['Rename or merge a group', 'تغییر نام یا ادغام گروه'],
  'au.undo':      ['Undo the last change', 'برگرداندن آخرین تغییر'],
  'au.activate':  ['Activate the list again', 'فعال‌سازی دوبارهٔ لیست'],
  'as.renamed':   ['%a renamed to %b', '%a شد %b'],
  'as.merged':    ['%a merged into %b', '%a در %b ادغام شد'],
  'as.undone':    ['undone: %a, by %u', 'برگردانده شد: %a، توسط %u'],
  'au.move':      ['Move names to a group', 'جابه‌جایی نام‌ها بین گروه‌ها'],
  'au.sync':      ['Make the two lists identical', 'یکسان کردن دو لیست'],
  'au.restore':   ['Restore a backup', 'بازگردانی پشتیبان'],
  'au.login':     ['Sign in', 'ورود'],
  'au.logout':    ['Sign out', 'خروج'],
  'au.check':     ['Run the checks', 'اجرای بررسی‌ها'],
  'au.ack':       ['Acknowledge an alert', 'تأیید دیدن یک هشدار'],
  'au.probe':     ['Test a name', 'تست یک نام'],
  'au.pwStart':   ['Start the port watch', 'شروع رصد پورت'],
  'au.pwStop':    ['Stop the port watch', 'توقف رصد پورت'],
  'au.logsSearch': ['Search the logs', 'جست‌وجو در لاگ‌ها'],
  'au.logsExport': ['Export from the logs', 'خروجی از لاگ‌ها'],
  'au.logsDownload': ['Download a day of the logs', 'دانلود یک روز از لاگ‌ها'],
  'au.logsNow':   ['Open the logs', 'باز کردن لاگ‌ها'],
  'au.logs':      ['Change, from the logs account', 'تغییر، از حساب لاگ‌ها'],
  'au.update':    ['Update the dashboard', 'به‌روزرسانی داشبورد'],
  'au.reconfigure': ['Reconfigure', 'پیکربندی دوباره'],
  'au.firewall':  ['Firewall rule', 'قانون فایروال'],
  'au.access':    ['Who may open the dashboard', 'دسترسی به داشبورد'],
  'au.identity':  ['Who this server is', 'هویت این سرور'],
  'au.acceptId':  ['Accept the identity', 'پذیرفتن هویت'],
  'au.role':      ['What this server is for', 'کار این سرور'],
  'au.peer':      ['The other server', 'سرور دیگر'],
  'au.pair':      ['Pair the two dashboards', 'جفت کردن دو داشبورد'],
  'au.unpair':    ['Unpair', 'برداشتن جفت'],
  'au.offer':     ['Show a pairing secret', 'نشان دادن رمز جفت‌شدن'],
  'au.peerTest':  ['Test the other server', 'آزمایش سرور دیگر'],
  'au.peerMoved': ['The other server moved', 'جابه‌جایی سرور دیگر'],
  'au.ping':      ['Ping settings', 'تنظیمات پینگ'],
  'au.pingTest':  ['Test a ping target', 'تست یک مقصد پینگ'],
  'au.activity':  ['Activity log settings', 'تنظیمات لاگ فعالیت'],
  'au.gapSeen':   ['Notice read', 'اطلاعیه دیده شد'],
  'au.logsAccount': ['Logs account', 'حساب لاگ‌ها'],
  'au.namesSet':  ['Set up the user names', 'تنظیم نام کاربرها'],
  'au.namesTest': ['Test the user names', 'آزمایش نام کاربرها'],
  'au.namesSwitch': ['Change how user names are shown', 'تغییر نمایش نام کاربرها'],
  'au.namesRemove': ['Remove the source of the user names', 'حذف منبع نام کاربرها'],
  'au.namesForget': ['Delete the stored user names', 'پاک کردن نام‌های ذخیره‌شدهٔ کاربرها'],
  'au.o.ok':      ['Done', 'انجام شد'],
  'au.o.failed':  ['Failed', 'شکست خورد'],
  'au.o.refused': ['Refused', 'رد شد'],
  'au.o.started': ['Started', 'شروع شد'],
  'au.o.kept':    ['Kept', 'نگه داشته شد'],
  'au.o.undone':  ['Undone', 'برگردانده شد'],
  'au.o.reverted': ['Went back by itself', 'خودش برگشت'],
  'au.o.peerFailed': ['Failed on the other server', 'روی سرور دیگر شکست خورد'],
  'au.o.dismissed': ['Dismissed', 'کنار گذاشته شد'],
  'au.o.notFound': ['Not found', 'پیدا نشد'],
  'au.o.superseded': ['Replaced', 'جایگزین شد'],
  'allow.none':      ['The list is empty: nothing goes through this server.', 'لیست خالی است: چیزی از این سرور نمی‌گذرد.'],
  'allow.noneMatch': ['Nothing on the list has this.', 'چیزی در لیست این را ندارد.'],
  'audit.none':      ['Nothing recorded with these filters.', 'با این فیلترها چیزی ثبت نشده است.'],
  'reg.none':        ['No name seen yet. Names appear here once a client asks for them.', 'هنوز نامی دیده نشده. نام‌ها وقتی کلاینتی آن‌ها را بپرسد اینجا می‌آیند.'],
  /* 1.9.2: what the read-only account is not shown */
  'ro.hidden':    ['••• stands for what only an admin sees: who may open the dashboard, and the secrets and addresses of other systems.',
                   '••• به‌جای چیزی است که فقط مدیر می‌بیند: چه کسی می‌تواند داشبورد را باز کند، و رازها و آدرس‌های سیستم‌های دیگر.'],
  'set.hiddenN':  ['%n set, shown to an admin only', '%n مورد تنظیم شده، فقط مدیر می‌بیند'],
  'set.hiddenSet': ['set, shown to an admin only', 'تنظیم شده، فقط مدیر می‌بیند'],
  'set.notSet':   ['not set', 'تنظیم نشده'],
  'peer.other':   ['the other server', 'سرور دیگر'],
  /* 1.9.6: a time leads to Logs */
  'at.complaint': ['Check %ip around this time in Logs', '%ip را حوالی همین زمان در لاگ‌ها بررسی کن'],
  'at.slice':     ['What the log has around this time, every address', 'آنچه لاگ حوالی همین زمان دارد، همهٔ آدرس‌ها'],
  'at.barOf':     ['Everything of %ip in this bar, in Logs', 'همهٔ کارهای %ip در این ستون، در لاگ‌ها'],
  'at.bar':       ['What the log has in this bar, every address', 'آنچه لاگ در این ستون دارد، همهٔ آدرس‌ها'],
  /* 1.9.6: when a list was read */
  'list.updated':  ['updated %w', 'به‌روزشده: %w'],
  'list.notAgain': ['Could not be read again. %e', 'دوباره خوانده نشد. %e'],
  /* 1.9.6: fields without words beside them, and texts without a restart */
  'lb.addName':   ['Name', 'نام'],
  'lb.addNote':   ['Why (kept in the list as a comment)', 'دلیل (در توضیح خط ذخیره می‌شود)'],
  'lb.filterSeen': ['Filter the names', 'فیلتر نام‌ها'],
  'lb.whichLog':  ['Which log', 'کدام لاگ'],
  'lb.paste':     ['The list of the other server', 'لیست سرور دیگر'],
  'allow.applyWarnNo': [
    'This will: write the file (after a timestamped backup to <code>%b</code>) and run <code>%s</code>. ' +
    'No service is restarted, because none is set in the config file (<code>[services] restart</code>). ' +
    'sniproxy reads its config only at startup.',
    'این کار: فایل را می‌نویسد (پس از یک پشتیبان زمان‌دار در <code>%b</code>) و <code>%s</code> را اجرا می‌کند. ' +
    'هیچ سرویسی ری‌استارت نمی‌شود، چون در فایل تنظیمات چیزی تعیین نشده (<code>[services] restart</code>). ' +
    'sniproxy کانفیگش را فقط در زمان شروع می‌خواند.'],
  'allow.applyBtnNo': ['Apply', 'اعمال'],
  'bk.restoredSame': ['Restored. The active names did not change, so nothing was restarted.', 'بازگردانی شد. نام‌های فعال عوض نشدند، پس چیزی ری‌استارت نشد.'],
  'bk.restoredNo': ['Restored and regenerated. No service was restarted.', 'بازگردانی و بازتولید شد. هیچ سرویسی ری‌استارت نشد.'],
  /* 1.9.6: the rows of Changes in words */
  'au.preview':   ['Preview: %a', 'پیش‌نمایش: %a'],
  'au.both':      ['%a, on both servers', '%a، روی هر دو سرور'],
  'au.from':      ['%a, from %n', '%a، از %n'],
  'au.recordOn':  ['Switch recording on', 'روشن کردن ثبت'],
  'au.recordOff': ['Switch recording off', 'خاموش کردن ثبت'],
  'au.updateCheck': ['Look for an update', 'جست‌وجوی نسخهٔ تازه'],
  'au.syncPush':  ['Copy this list to the other server', 'کپی این لیست به سرور دیگر'],
  'au.syncPull':  ['Take the list of the other server', 'گرفتن لیست سرور دیگر'],
  'au.syncedFromMe': ['The other server took this list', 'سرور دیگر این لیست را گرفت'],
  'au.apply':     ['Change the list', 'تغییر لیست'],
  'au.applyBoth': ['Change the list on both servers', 'تغییر لیست روی هر دو سرور'],
  'au.portwatch': ['Port watch', 'رصد پورت'],
  'au.o.rolledBack': ['Put back', 'برگردانده شد'],
  'au.o.interrupted': ['Interrupted', 'نیمه‌کاره ماند'],
  'au.o.broken':  ['Failed, not put back', 'ناموفق، برنگشت'],
  'au.o.canProxy': ['Can be proxied', 'پروکسی‌شدنی'],
  'au.o.cannotProxy': ['Cannot be proxied', 'پروکسی‌نشدنی'],
  'au.o.notSure': ['Not certain', 'نامعلوم'],
  'aq.complaint': ['Complaint of %i around %t, ±%m min', 'شکایت %i حوالی %t، ±%m دقیقه'],
  'aq.ip':        ['Everything of %i', 'همهٔ کارهای %i'],
  'aq.name':      ['Who used %n', 'چه کسی از %n استفاده کرد'],
  'aq.both':      ['Rows of %i for %n', 'ردیف‌های %i برای %n'],
  'aq.all':       ['Every address', 'همهٔ آدرس‌ها'],
  'aq.range':     ['%a to %b', 'از %a تا %b'],
  'aq.dns':       ['DNS answers only', 'فقط جواب‌های DNS'],
  'aq.conn':      ['connections only', 'فقط اتصال‌ها'],
  'aq.ours':      ['answered with our address only', 'فقط با آدرس ما'],
  'aq.upstream':  ['answered with the site’s own address only', 'فقط با آدرس خود سایت'],
  'aq.failed':    ['failures only', 'فقط خطاها'],
  'aq.noName':    ['connections without a site name only', 'فقط اتصال‌های بدون نام سایت'],
  'aq.archive':   ['the archive too', 'آرشیو هم خوانده شد'],
  'aq.from':      ['from row %n on', 'از ردیف %n به بعد'],
  'as.operator':  ['as an admin', 'به عنوان مدیر'],
  'as.viewer':    ['a viewer', 'کاربر فقط مشاهده'],
  'as.support':   ['support', 'پشتیبانی'],
  'as.mayExport': ['Support may export a CSV', 'پشتیبانی اجازهٔ خروجی CSV دارد'],
  'as.noExport':  ['Support may not export a CSV', 'پشتیبانی اجازهٔ خروجی CSV ندارد'],
  'as.exportOff': ['The CSV is switched off for support', 'خروجی CSV برای پشتیبانی خاموش است'],
  'as.logs':      ['a user of the logs only', 'کاربر فقط لاگ‌ها'],
  'as.today':     ['today', 'امروز'],
  'as.now':       ['Today\'s busiest addresses and names, and the newest rows', 'پرکارترین آدرس‌ها و نام‌های امروز، و تازه‌ترین ردیف‌ها'],
  'as.noLogs':    ['A viewer does not see the activity log', 'کاربر فقط مشاهده لاگ فعالیت را نمی‌بیند'],
  'as.opOnly':    ['Only an admin changes how the log is kept', 'فقط مدیر نحوهٔ نگه‌داری لاگ را عوض می‌کند'],
  'as.lock':      ['Too many failed attempts', 'تلاش ناموفق بیش از حد'],
  'as.lockAccount': ['Too many failed attempts for this account', 'تلاش ناموفق بیش از حد برای این حساب'],
  'as.lockName':  ['Too many failed attempts for this name', 'تلاش ناموفق بیش از حد برای این نام'],
  'as.noUser':    ['Unknown user name', 'نام کاربری ناشناخته'],
  'as.download':  ['The archived day %d, %s', 'روز آرشیوشدهٔ %d، %s'],
  'as.noDay':     ['No archived file for this day', 'برای این روز فایل آرشیوی نیست'],
  'as.notice':    ['The notice about days from before version 1.9.0', 'اعلان روزهای پیش از نسخهٔ 1.9.0'],
  'as.from':      ['from version %v', 'از نسخهٔ %v'],
  'as.latest':    ['The latest is %v', 'تازه‌ترین نسخه %v است'],
  'as.version':   ['It runs version %v', 'نسخهٔ %v روی آن است'],
  'as.trial':     ['On trial until somebody keeps it', 'آزمایشی، تا کسی نگهش دارد'],
  'as.notInTime': ['Nobody confirmed it in time', 'کسی به‌موقع تأیید نکرد'],
  'as.answered':  ['%n of %s answered', '%n از %s جواب داد'],
  'as.every':     ['Every %n s: ', 'هر %n ثانیه: '],
  'as.noTarget':  ['no target', 'بدون مقصد'],
  'as.recordOn':  ['Recording starts with the dashboard', 'ثبت با شروع داشبورد آغاز می‌شود'],
  'as.recordOff': ['Nothing new is recorded', 'چیز تازه‌ای ثبت نمی‌شود'],
  'as.offer':     ['A pairing secret, valid for %n minutes', 'رمز جفت‌شدن، %n دقیقه معتبر'],
  'as.offerGone': ['The pairing secret was withdrawn', 'رمز جفت‌شدن پس گرفته شد'],
  'as.paired':    ['Paired with %n (%h), version %v, over %s', 'جفت شد با %n (%h)، نسخهٔ %v، از راه %s'],
  'as.unpaired':  ['The pairing was removed; the other server has to be unpaired too', 'جفت‌شدن برداشته شد؛ سرور دیگر هم باید از جفت خارج شود'],
  'as.told':      ['%n was told: this dashboard now answers on %s port %p', 'به %n گفته شد: این داشبورد اکنون روی %s پورت %p جواب می‌دهد'],
  'as.moved':     ['%n now answers on %s port %p; the pairing stays', '%n اکنون روی %s پورت %p جواب می‌دهد؛ جفت‌شدن می‌ماند'],
  'as.byOn':      ['by %u on %n', 'به دست %u روی %n'],
  'as.madeSame':  ['%n made its list the same as this one, at the request of %u', '%n به خواست %u لیستش را مثل این سرور کرد'],
  'as.fwAllow':   ['Allow %w', 'اجازه به %w'],
  'as.fwRemove':  ['Remove %w', 'حذف %w'],
  'as.csvStarted': ['The CSV export was started', 'خروجی CSV شروع شد'],
  'as.csvRows':   ['CSV export: %n rows', 'خروجی CSV: %n ردیف'],
  'as.csvLimit':  ['stopped at the limit', 'در حد مجاز متوقف شد'],
  'as.csvCancelled': ['cancelled', 'لغو شد'],
  'as.csvNote':   ['something was missing, see the text of this row', 'چیزی کم بود، متن همین ردیف را ببین'],
  'as.nm.on':     ['fetching the names: %v', 'گرفتن نام‌ها: %v'],
  'as.nm.viewers': ['viewers see the names: %v', 'کاربران فقط مشاهده نام‌ها را می‌بینند: %v'],
  'as.nm.first':  ['users instead of addresses: %v', 'کاربر به جای آدرس: %v'],
  'as.nm.forgot': ['with the stored names', 'همراه با نام‌های ذخیره‌شده'],
  'as.newUser':   ['a new user, %r', 'کاربر تازه، %r'],
  'as.roleNow':   ['was %a, is now %b', 'قبلاً %a، حالا %b'],
  'as.userGone':  ['removed (was %r)', 'حذف شد (%r بود)'],
  'as.newPass':   ['a new password', 'رمز تازه'],
  'as.sessions':  ['the user has to sign in again', 'باید دوباره وارد شود'],
  'as.keep':      ['How the log is kept: %w', 'نحوهٔ نگه‌داری لاگ: %w'],
  'as.updating':  ['The dashboard was just being updated', 'داشبورد همان وقت در حال به‌روزرسانی بود'],
  'as.type':      ['The word typed to confirm was not %w', 'کلمهٔ تأیید %w نبود'],
  'as.csvError':  ['stopped by an error', 'به‌خاطر خطا متوقف شد'],
  'as.peer':      ['the other server (%n)', 'سرور دیگر (%n)'],
  'as.peerUnknown': ['an unknown server', 'سروری ناشناخته'],
  'as.itself':    ['the dashboard itself', 'خود داشبورد'],
  'as.cli':       ['the command line', 'خط فرمان'],
  /* 1.9.5: one short line, the rest behind "?"; and what is not known yet is not called empty */
  'pg.everyShort': ['A slow or silent target is reported after about 3 minutes.', 'مقصد کند یا بی‌جواب پس از حدود ۳ دقیقه گزارش می‌شود.'],
  'set.pairShort': ['Replaces SSH as root with a small signed API between the two. Done once.', 'به‌جای SSH با root، یک API کوچک و امضاشده میان دو سرور. یک بار انجام می‌شود.'],
  /* 1.19.0: a change of both servers, one after the other, and the line over the list */
  'pj.running':  ['One server after the other. This takes a few minutes.', 'یک سرور بعد از دیگری. چند دقیقه طول می‌کشد.'],
  'pj.goesOn':   ['It goes on if this page is closed.', 'با بستن این صفحه هم ادامه پیدا می‌کند.'],
  'pj.more':     ['another %a', '%a دیگر'],
  'pj.left':     ['not done', 'انجام نشد'],
  'pj.away':     ['This dashboard does not answer just now. The steps come again when it does.', 'این داشبورد الان جواب نمی‌دهد. با برگشتنش مرحله‌ها دوباره نشان داده می‌شوند.'],
  'pj.failed':   ['The last change over both servers stopped before its end.', 'آخرین تغییر روی دو سرور پیش از پایان متوقف شد.'],
  'pj.lost':     ['How it ended is not known here.', 'اینجا معلوم نیست چطور تمام شد.'],
  'pj.look':     ['Compare the two servers to see how they are now.', 'دو سرور را مقایسه کن تا ببینی الان چطورند.'],
  'pj.steps':    ['Its steps', 'مرحله‌هایش'],
  'pn.differ':   ['This list and that of %n differ:', 'این لیست و لیست %n فرق دارند:'],
  'pn.here':     ['only here: %n', 'فقط اینجا: %n'],
  'pn.there':    ['only there: %n', 'فقط آنجا: %n'],
  'pn.groups':   ['in another group: %n', 'در گروه دیگر: %n'],
  'pn.lines':    ['only in comments or in lines that are switched off', 'فقط در توضیح‌ها یا خط‌های خاموش'],
  'pn.at':       ['as of %t', 'تا %t'],
  'pn.make':     ['Make them the same…', 'یکسانشان کن…'],
  'pn.same':     ['The same list as on %n. Last look: %t', 'همان لیست %n است. آخرین نگاه: %t'],
  'pn.notYet':   ['Whether %n has the same list is not known just now. It is looked at by itself within the hour.', 'الان معلوم نیست لیست %n همین است یا نه. تا یک ساعت دیگر خودکار نگاه می‌شود.'],
  'sa.title':    ['Same on both servers', 'یکسان روی هر دو سرور'],
  'sa.help':     ['What is ticked goes to the other server within seconds of a change, in both directions, so either dashboard may be used. When the same thing was changed on both, the later change stays, and the other one can be put back. An account that was removed or switched off is signed out on both at once. Passwords (as hashes), the bot token and the token of the user system travel encrypted. An account that stands in config.ini counts like any other. An admin of either server can tick a part, and with the accounts ticked an admin of one is an admin of the other. The domain list does not go over by itself: that is a button on its own page.',
    'آنچه تیک دارد چند ثانیه بعد از هر تغییر به سرور دیگر می‌رود، در هر دو جهت؛ پس از هر کدام از دو داشبورد می‌شود استفاده کرد. اگر یک چیز در هر دو عوض شده باشد، تغییر دیرتر می‌ماند و آن یکی را می‌شود برگرداند. حسابی که حذف یا غیرفعال شود همان لحظه در هر دو بیرون می‌رود. رمزها (به شکل هش)، توکن ربات و توکن سیستم کاربران رمزگذاری‌شده می‌روند. حسابی که در config.ini است هم مثل بقیه حساب می‌شود. مدیر هر کدام از دو سرور می‌تواند بخشی را تیک بزند، و اگر حساب‌ها تیک داشته باشند مدیر یکی مدیر دیگری هم هست. لیست دامنه خودکار نمی‌رود: آن یک دکمه در صفحهٔ خودش است.'],
  'sa.accept':   ['This server takes part', 'این سرور شرکت می‌کند'],
  'sa.acceptHint': ['Off: nothing is given to the other server or taken from it, whatever is ticked there.', 'خاموش: هر چه آنجا تیک خورده باشد، چیزی به سرور دیگر داده یا از آن گرفته نمی‌شود.'],
  'sa.shows':    ['The other dashboard may show my data', 'داشبورد دیگر می‌تواند داده‌های من را نشان دهد'],
  'sa.showsHint': ['For “Both servers” at the top of its pages. Off: it gets nothing, and says so there.', 'برای «هر دو سرور» در بالای صفحه‌هایش. خاموش: چیزی نمی‌گیرد و همان‌جا می‌گوید.'],
  'sa.now':      ['Sync now', 'همین حالا یکسان کن'],
  'sa.part':     ['Part', 'بخش'],
  'sa.last':     ['Last change', 'آخرین تغییر'],
  'sa.hGroups':  ['kinds, pins, platforms, names for people, always download or play', 'نوع‌ها، مهم‌ها، پلتفرم‌ها، نام‌های خوانا، همیشه دانلود یا بازی'],
  'sa.hAccounts': ['users, roles, passwords, switched off or not, export by support', 'کاربران، نقش‌ها، رمزها، غیرفعال بودن، خروجی برای پشتیبانی'],
  'sa.hDecisions': ['hidden destinations, “not this” in Maybe missing, “known” in Unusual use', 'مقصدهای پنهان، «این نه» در شاید جا مانده، «شناخته‌شده» در مصرف غیرعادی'],
  'sa.hTests':   ['what is tested; each server still tests for itself', 'چه چیزی آزمایش شود؛ هر سرور خودش آزمایش می‌کند'],
  'sa.hTelegram': ['bot, group, topics, grades, language, quiet hours', 'ربات، گروه، تاپیک‌ها، درجه‌ها، زبان، ساعت‌های آرام'],
  'sa.hSystem':  ['address, token, on or off, who sees names', 'آدرس، توکن، روشن یا خاموش، چه کسی نام‌ها را می‌بیند'],
  'sa.hLimits':  ['activity log, unusual use, colours of games, alert limits', 'گزارش فعالیت، مصرف غیرعادی، رنگ بازی‌ها، حد هشدارها'],
  'sa.off':      ['switched off', 'خاموش'],
  'sa.same':     ['the same', 'یکسان'],
  'sa.differs':  ['%n different', '%n مورد فرق دارد'],
  'sa.waiting':  ['waiting for the other server', 'منتظر سرور دیگر'],
  'sa.trouble':  ['does not work', 'کار نمی‌کند'],
  'sa.held':     ['An older config.ini was put back here.', 'اینجا یک config.ini قدیمی‌تر برگردانده شده.'],
  'sa.asHere':   ['As here', 'مثل اینجا'],
  'sa.asThere':  ['As on %n', 'مثل %n'],
  'sa.notPaired': ['This works between two paired dashboards. Pair them first, in the card beside this one.', 'این بین دو داشبورد جفت‌شده کار می‌کند. اول در کارت کناری جفتشان کن.'],
  'sa.older':    ['The dashboard on %n is older than %v. Update it there first.', 'داشبورد %n از نسخهٔ %v قدیمی‌تر است. اول همان‌جا به‌روزش کن.'],
  'sa.again':    ['It is tried again by itself.', 'خودکار دوباره امتحان می‌شود.'],
  'sa.clocks':   ['The clocks of the two servers are %a apart. Which change was later is still judged rightly, by one clock.', 'ساعت دو سرور %a با هم فرق دارد. این‌که کدام تغییر دیرتر بوده باز هم درست سنجیده می‌شود، با یک ساعت.'],
  'sa.okAt':     ['The two last agreed: %t', 'آخرین هماهنگی دو سرور: %t'],
  'sa.all':      ['Keep all of it the same…', 'همه را یکسان نگه دار…'],
  'sa.never':    ['Never carried over: %w', 'هرگز منتقل نمی‌شود: %w'],
  'sa.limits':   ['Single limits', 'تک‌تک حدها'],
  'sa.leftOut':  ['%n left out', '%n کنار گذاشته'],
  'sa.ownEach':  ['each server its own', 'هر سرور مال خودش'],
  'sa.leave':    ['Leave this one out', 'این یکی را کنار بگذار'],
  'sa.isLeft':   ['Left out: each server keeps its own.', 'کنار گذاشته شد: هر سرور مال خودش را نگه می‌دارد.'],
  'sa.allow':    ['The allowed addresses of the two differ', 'آدرس‌های مجاز دو سرور فرق دارند'],
  'sa.onlyHere': ['Only here:', 'فقط اینجا:'],
  'sa.onlyThere': ['Only on %n:', 'فقط روی %n:'],
  'sa.allowHint': ['Only shown, never carried over: a wrong one would lock you out of both.', 'فقط نشان داده می‌شود و منتقل نمی‌شود: یک اشتباه در را به روی هر دو می‌بندد.'],
  'sa.replaced': ['Gave way to a later change', 'جایش را به تغییر دیرتر داد'],
  'sa.replacedHint': ['These were changed on both servers. The later change stayed.', 'این‌ها در هر دو سرور عوض شده بودند. تغییر دیرتر ماند.'],
  'sa.was':      ['It was: %w (%u on %s).', 'این بود: %w (%u روی %s).'],
  'sa.nothing':  ['not there', 'نبود'],
  'sa.by':       ['Changed by %u on %s.', '%u روی %s عوضش کرد.'],
  'sa.putBack':  ['Put back', 'برگردان'],
  'sa.isBack':   ['It is back, on both servers.', 'برگشت، روی هر دو سرور.'],
  'sa.looking':  ['Reading what %n has…', 'در حال خواندن آنچه %n دارد…'],
  'sa.choose':   ['Whose settings should both servers have?', 'هر دو سرور تنظیمات کدام را داشته باشند؟'],
  'sa.chooseHint': ['Nothing has been changed yet.', 'هنوز چیزی عوض نشده است.'],
  'sa.already':  ['The same on both already (%n).', 'همین حالا در هر دو یکسان است (%n).'],
  'sa.both':     ['Both put together', 'هر دو با هم'],
  'sa.bothHint': ['nothing is lost; where they differ, as here', 'چیزی از بین نمی‌رود؛ جایی که فرق دارند، مثل اینجا'],
  'sa.mine':     ['As on %n', 'مثل %n'],
  'sa.has':      ['has %n', '%n مورد دارد'],
  'sa.empty':    ['has none', 'چیزی ندارد'],
  'sa.lost':     ['%n of these are then gone from one of the servers.', '%n مورد از این‌ها از یکی از سرورها پاک می‌شود.'],
  'sa.rows':     ['%n different', '%n مورد فرق دارد'],
  'sa.sameRows': ['%n the same', '%n مورد یکسان'],
  'sa.after':    ['On both afterwards', 'بعد از این، روی هر دو'],
  'sa.secret':   ['(other password or token)', '(رمز یا توکن دیگر)'],
  'sa.gone':     ['removed', 'حذف'],
  'sa.go':       ['Do it on both servers', 'روی هر دو سرور انجام بده'],
  'sa.chosen':   ['Done. From now on a change on either server goes to the other.', 'انجام شد. از این به بعد هر تغییر در هر کدام به دیگری می‌رود.'],
  'sa.askOff':   ['Switch off “%p” on both servers? Each keeps what it has now, and changes stay where they are made.', '«%p» روی هر دو سرور خاموش شود؟ هر کدام آنچه الان دارد نگه می‌دارد و تغییرها همان‌جا می‌مانند.'],
  'sa.offYes':   ['Switch it off', 'خاموش کن'],
  'sa.isOff':    ['Switched off. Each server keeps its own.', 'خاموش شد. هر سرور مال خودش را نگه می‌دارد.'],
  'sa.syncing':  ['Talking to %n…', 'در حال گفت‌وگو با %n…'],
  'sa.talked':   ['Done: %a came, %b went.', 'انجام شد: %a مورد آمد، %b مورد رفت.'],
  'sa.talkedNone': ['Done. There was nothing to carry over.', 'انجام شد. چیزی برای بردن نبود.'],
  'sa.talkedLost': ['%n were changed on both: see below.', '%n مورد در هر دو عوض شده بود: پایین را ببین.'],
  'pu.title':    ['Version of the other dashboard', 'نسخهٔ داشبورد دیگر'],
  'pu.here':     ['here', 'اینجا'],
  'pu.go':       ['Update %n to %v', 'به‌روزرسانی %n به %v'],
  'pu.ask':      ['Update the dashboard on %n to %v, the version that runs here? It checks itself and goes back if it does not run well. DNS there is not touched.', 'داشبورد %n به %v به‌روز شود، همان نسخه‌ای که اینجا اجرا می‌شود؟ خودش را بررسی می‌کند و اگر خوب کار نکند برمی‌گردد. به DNS آنجا دست نمی‌زند.'],
  'pu.yes':      ['Update it', 'به‌روزش کن'],
  'pu.running':  ['%n is being updated:', '%n در حال به‌روزرسانی:'],
  'pu.away':     ['waiting for its answer', 'منتظر جوابش'],
  'pu.same':     ['%n runs the same version.', '%n همین نسخه را اجرا می‌کند.'],
  'pu.newer':    ['%n runs another version. This server is updated in Settings, This server.', '%n نسخهٔ دیگری را اجرا می‌کند. این سرور در تنظیمات، این سرور به‌روز می‌شود.'],
  'pu.accept':   ['Let %n update this dashboard', '%n اجازه دارد این داشبورد را به‌روز کند'],
  'feed.noneMatch': ['No connection in the buffer matches these filters.', 'هیچ اتصالی در بافر با این فیلترها نمی‌خواند.'],
  'dbg.pick':     ['Type an address and press Watch: its connections through the proxy appear here.',
                   'آدرسی را بنویس و رصد کن: اتصال‌هایش از طریق پروکسی اینجا می‌آیند.'],
  /* 1.9.6: when a backup was made; the pair compared by itself; the other server after a change of this one */
  'bk.made':      ['Made %t. The file itself is dated %l: as a rule, when the list in it was last changed.',
                   'ساخته‌شده: %t. تاریخ خود فایل %l است: معمولاً زمان آخرین تغییر لیستِ داخل آن.'],
  'bk.madeFile':  ['The name does not say when it was made. The file is dated %l: often when the list in it was last changed.',
                   'نامش نمی‌گوید کی ساخته شده. تاریخ فایل %l است: اغلب زمان آخرین تغییر لیستِ داخل آن.'],
  'sync.looking': ["comparing with %n's list…", 'در حال مقایسه با لیست %n…'],
  'sync.nowSame': ["%n's file is the same as this one now.", 'فایل %n اکنون با فایل این سرور یکسان است.'],
  'sync.nowDiffers': ['Only this server was changed: %n has another list now.', 'فقط این سرور تغییر کرد: لیست %n اکنون فرق دارد.'],
  'sync.nowNames': ['Only this server was changed: %n has the same names, but its file differs in other lines (comments, groups).',
                   'فقط این سرور تغییر کرد: نام‌های %n یکسان است، ولی خط‌های دیگر فایلش (توضیح‌ها، گروه‌ها) فرق دارد.'],
  'sync.nowUnknown': ['Only this server was changed. %n could not be asked for its list: %w', 'فقط این سرور تغییر کرد. لیست %n را نشد پرسید: %w'],
  'sync.offer':   ['Make the other server the same…', 'سرور دیگر را هم همین‌طور کن…'],
  'next.clear':   ['Show all of them', 'نمایش همه'],
  'next.add':     ['Add the first one', 'افزودن اولین دامنه'],
  'next.type':    ['Type an address', 'نوشتن یک آدرس'],
  'dbg.pickUser': ['Type a user and press Watch: their connections through the proxy appear here, also after they get another address.',
                   'کاربری را بنویس و رصد کن: اتصال‌هایش از طریق پروکسی اینجا می‌آیند، حتی وقتی آدرس دیگری بگیرد.'],
  'next.typeUser': ['Type a user', 'نوشتن یک کاربر'],
  'col.firstByAny': ['first seen (by anyone)', 'اولین مشاهده (از هر کسی)'],
  'cmp.same':     ['Both servers have the same list', 'هر دو سرور یک لیست دارند'],
  'cmp.names':    ['The names are the same, but the two files differ in other lines (comments, groups)',
                   'نام‌ها یکسان است، ولی خط‌های دیگر دو فایل (توضیح‌ها، گروه‌ها) فرق دارد'],
  'cmp.differ':   ['The two lists differ. Names only here: %a; only on the other server: %b',
                   'دو لیست فرق دارند. نام‌های فقط اینجا: %a؛ فقط روی سرور دیگر: %b'],
  'cmp.none':     ['The two lists have not been compared yet', 'دو لیست هنوز مقایسه نشده‌اند'],
  'cmp.stale':    ['The list was changed after the last comparison', 'بعد از آخرین مقایسه، لیست تغییر کرده است'],
  'cmp.auto':     ['Last automatic comparison: %t (%a ago)', 'آخرین مقایسهٔ خودکار: %t (%a پیش)'],
  'cmp.at':       ['last compared: %t', 'آخرین مقایسه: %t'],
  'cmp.next':     ['the next at about %t', 'بعدی حدود %t'],
  'set.cmpHalf':  ['“Apply to both servers” stopped half-way at %t: whether the other server has the new list is not known.',
                   '«اعمال روی هر دو سرور» در %t نیمه‌کاره ماند: معلوم نیست سرور دیگر لیست جدید را دارد یا نه.'],
  'set.cmpFailed': ['The last try, at %t, did not work: %w', 'آخرین تلاش برای مقایسه، در %t، انجام نشد: %w'],
  'set.cmpFailedOnly': ['The last try to compare the lists, at %t, did not work.', 'آخرین تلاش برای مقایسهٔ لیست‌ها، در %t، انجام نشد.'],
  'set.cmpHourly': ['This server compares them by itself about once an hour.', 'این سرور خودش حدود هر یک ساعت آن‌ها را مقایسه می‌کند.'],

  /* 1.10.0: users, API tokens, the webhook and the reference servers */
  'us.title':     ['Users', 'کاربران'],
  'us.help':      ['Removing or disabling a user, a new password or another role ends that user’s sessions at once.',
                   'با حذف یا غیرفعال کردن یک کاربر، رمز تازه یا نقش دیگر، نشست‌های او همان لحظه بسته می‌شود.'],
  'us.name':      ['Name', 'نام'],
  'us.role':      ['Role', 'نقش'],
  'us.state':     ['State', 'وضعیت'],
  'us.last':      ['Last sign-in', 'آخرین ورود'],
  'us.admin':     ['admin', 'مدیر'],
  'us.support':   ['support', 'پشتیبانی'],
  'us.supportHint': ['Support sees all that a viewer sees, and the user names, Logs and one user live too; it changes nothing.', 'پشتیبانی همهٔ آنچه نقش فقط مشاهده می‌بیند را می‌بیند، به‌اضافهٔ نام کاربرها، لاگ‌ها و تماشای زندهٔ یک کاربر؛ و نمی‌تواند چیزی را عوض کند.'],
  'us.supportTitle': ['Support', 'پشتیبانی'],
  'us.supportExport': ['Support may export what it finds in Logs as a CSV', 'پشتیبانی می‌تواند یافته‌های لاگ‌ها را به صورت CSV بگیرد'],
  'us.viewer':    ['viewer', 'فقط مشاهده'],
  'us.logs':      ['logs', 'لاگ‌ها'],
  'us.adminHint': ['An admin may do everything here, also manage users.', 'مدیر همهٔ کارهای اینجا را می‌تواند انجام دهد، از جمله مدیریت کاربران.'],
  'us.viewerHint': ['A viewer sees every place except Logs, and changes nothing.', 'این نقش همه‌جا را جز لاگ‌ها می‌بیند و نمی‌تواند چیزی را عوض کند.'],
  'us.logsHint':  ['The logs role sees the activity log and nothing else.', 'این نقش فقط لاگ فعالیت را می‌بیند.'],
  'us.min':       ['The password has at least %n characters.', 'رمز دست‌کم %n نویسه دارد.'],
  'us.you':       ['you', 'شما'],
  'us.on':        ['active', 'فعال'],
  'us.off':       ['disabled', 'غیرفعال'],
  'us.pass':      ['Password', 'رمز'],
  'us.addTitle':  ['Add a user', 'افزودن کاربر'],
  'us.add':       ['Add', 'افزودن'],
  'us.enable':    ['Enable', 'فعال کن'],
  'us.disable':   ['Disable', 'غیرفعال کن'],
  'us.reset':     ['New password', 'رمز تازه'],
  'us.remove':    ['Remove', 'حذف'],
  'us.change':    ['Change', 'عوض کن'],
  'us.added':     ['%n was added.', '%n اضافه شد.'],
  'us.enabled':   ['%n can sign in again.', '%n دوباره می‌تواند وارد شود.'],
  'us.ended':     ['Done. The sessions of %n have ended.', 'انجام شد. نشست‌های %n بسته شد.'],
  'us.askRemove': ['Remove %n? Whoever is signed in with it is out at once.', '%n حذف شود؟ هر کس با آن وارد شده همان لحظه بیرون می‌رود.'],
  'us.askDisable': ['Disable %n? Whoever is signed in with it is out at once. It can be enabled again.', '%n غیرفعال شود؟ هر کس با آن وارد شده همان لحظه بیرون می‌رود. بعداً می‌شود دوباره فعالش کرد.'],
  'us.askRole':   ['Make %n: %r? This user has to sign in again.', 'نقش %n بشود: %r؟ این کاربر باید دوباره وارد شود.'],
  'us.askLogs':   ['This role needs a new password.', 'این نقش رمز تازه می‌خواهد.'],
  'us.askPassword': ['A new password for %n:', 'رمز تازه برای %n:'],
  'sy.never':     ['never', 'هرگز'],
  'sy.once':      ['Copy it now: it is shown this once.', 'همین حالا کپی‌اش کن: فقط همین یک بار نشان داده می‌شود.'],
  'sy.copy':      ['Copy', 'کپی'],
  'sy.copied':    ['Copied', 'کپی شد'],
  'sy.close':     ['Close', 'بستن'],
  'sy.pin':       ['Certificate fingerprint', 'اثر انگشت گواهی'],
  'sy.pinPh':     ['SHA-256, only if it is self-signed', 'فقط اگر خودامضا است'],
  'tk.title':     ['API tokens', 'توکن‌های API'],
  'tk.help':      ['With a token another system reads this server over the API. It opens what is ticked, from its own addresses, and nothing else. One token for each system: then one can be revoked without the others noticing.',
                   'با توکن، یک سیستم دیگر از راه API این سرور را می‌خواند. فقط آنچه تیک خورده را، فقط از آدرس‌های خودش باز می‌کند. برای هر سیستم یک توکن جدا: این‌طور باطل کردن یکی به بقیه کاری ندارد.'],
  'tk.addTitle':  ['Make a token', 'ساخت توکن'],
  'tk.name':      ['For which system', 'برای کدام سیستم'],
  'tk.from':      ['Its addresses', 'آدرس‌هایش'],
  'tk.days':      ['Good for (days)', 'اعتبار (روز)'],
  'tk.scopes':    ['What it may read', 'چه چیزی را بخواند'],
  'tk.scopesCol': ['May read', 'می‌خواند'],
  'tk.make':      ['Make the token', 'توکن را بساز'],
  'tk.left':      ['The token of %n was made after this place was left, so it is not shown. Revoke it and make another one.',
                   'توکن %n بعد از ترک این بخش ساخته شد و برای همین نشان داده نمی‌شود. باطلش کن و یکی دیگر بساز.'],
  'tk.made':      ['The token of %n.', 'توکن %n.'],
  'tk.used':      ['Last used', 'آخرین استفاده'],
  'tk.until':     ['Good until', 'اعتبار تا'],
  'tk.expired':   ['expired', 'منقضی'],
  'tk.soon':      ['soon', 'به‌زودی'],
  'tk.none':      ['No tokens: no other system can read this server.', 'توکنی نیست: هیچ سیستم دیگری این سرور را نمی‌خواند.'],
  'tk.extend':    ['Extend', 'تمدید'],
  'tk.askExtend': ['For how many days from now is the token of %n good? The other system notices nothing.', 'توکن %n از الان تا چند روز معتبر باشد؟ سیستم دیگر متوجه چیزی نمی‌شود.'],
  'tk.extended':  ['The token of %n is good until %t.', 'توکن %n تا %t معتبر است.'],
  'tk.revoke':    ['Revoke', 'باطل کن'],
  'tk.revoked':   ['The token of %n does not work any more.', 'توکن %n دیگر کار نمی‌کند.'],
  'tk.askRevoke': ['Revoke the token of %n? That system is shut out at once, and it cannot be undone.', 'توکن %n باطل شود؟ آن سیستم همان لحظه قطع می‌شود و برگشتی ندارد.'],
  'tk.sMonitor':  ['health, services, ping, network speed', 'سلامت، سرویس‌ها، پینگ، سرعت شبکه'],
  'tk.sAlerts':   ['problems, open and over', 'مشکل‌های باز و تمام‌شده'],
  'tk.sTraffic':  ['traffic by address', 'ترافیک به تفکیک آدرس'],
  'tk.sLogs':     ['the activity log; each search is written down', 'لاگ فعالیت؛ هر جستجو ثبت می‌شود'],
  'tk.sDomains':  ['the domain list, for a server that compares its own', 'لیست دامنه‌ها، برای سروری که لیستش را مقایسه می‌کند'],
  'tk.plain':     ['This dashboard is open over plain HTTP: a token works from private addresses only.', 'این داشبورد با HTTP ساده باز است: توکن فقط از آدرس‌های خصوصی کار می‌کند.'],
  'tk.how':       ['The API is at %a. What it answers is in its %o; the guide for developers is %g of the project.', 'API در %a است. جواب‌هایش در %o آن نوشته شده؛ راهنمای برنامه‌نویس‌ها %g پروژه است.'],
  'tk.fingerprint': ['SHA-256 fingerprint of this dashboard’s certificate:', 'اثر انگشت گواهی این داشبورد:'],
  'nm.spansMore': ['and more, older ones', 'و بیشتر، قدیمی‌ترها'],
  'nm.title':     ['User names', 'نام کاربرها'],
  'nm.help':      ['The system that manages the users knows which user has which address. Its names are fetched every minute and shown beside the addresses, each at its own time. Nothing is sent there; it is only read, below <code>/api/ip-assignments/</code>, with a token that is made there. The names are never written into the logs, alerts, messages, the webhook or the API. Viewers do not see them until you switch that on: often they are mobile numbers.',
    'سیستمی که کاربرها را مدیریت می‌کند می‌داند کدام آدرس مال کدام کاربر است. نام‌ها هر دقیقه از آن گرفته و کنار آدرس‌ها نشان داده می‌شود، هر کدام برای زمان خودش. چیزی به آنجا فرستاده نمی‌شود؛ فقط خوانده می‌شود، زیر <code>/api/ip-assignments/</code>، با توکنی که همان‌جا ساخته می‌شود. نام‌ها هیچ‌وقت در لاگ‌ها، هشدارها، پیام‌ها، وب‌هوک یا API نوشته نمی‌شوند. کاربران فقط مشاهده آن‌ها را نمی‌بینند مگر این که روشنش کنی: خیلی وقت‌ها شمارهٔ موبایل‌اند.'],
  'nm.none':      ['Not set up: only addresses are shown.', 'تنظیم نشده: فقط آدرس‌ها نشان داده می‌شوند.'],
  'nm.url':       ['Base address', 'آدرس پایه'],
  'nm.token':     ['Token made there', 'توکنی که آنجا ساخته شده'],
  'nm.keepToken': ['empty: the one that is there', 'خالی: همان که هست'],
  'nm.test':      ['Test', 'آزمایش'],
  'nm.set':       ['Test and save', 'آزمایش و ذخیره'],
  'nm.asking':    ['Asking it…', 'در حال پرسیدن…'],
  'nm.saved':     ['Saved and on. The names of the last days come in now.', 'ذخیره و روشن شد. نام‌های روزهای گذشته الان می‌آید.'],
  'nm.fetched':   ['Last fetched', 'آخرین دریافت'],
  'nm.behind':    ['older ones are still coming in; until then no name is shown', 'قدیمی‌ترها هنوز در راه‌اند؛ تا آن موقع نامی نشان داده نمی‌شود'],
  'nm.ips':       ['Addresses with a user now', 'آدرس‌هایی که الان کاربر دارند'],
  'nm.size':      ['Stored', 'ذخیره‌شده'],
  'nm.onoff':     ['Fetch and show names', 'گرفتن و نشان دادن نام‌ها'],
  'nm.viewers':   ['Viewers see the names, too', 'کاربران فقط مشاهده هم نام‌ها را می‌بینند'],
  'nm.first':     ['Show users instead of addresses', 'نمایش کاربر به‌جای IP'],
  'nm.firstHint': ['In the lists, the Logs and their CSV the user of that time stands in place of the address, and lists count users. The address is one click away, and stays where no user is known. Only what is shown changes, for everybody who may see the names.',
    'در فهرست‌ها، لاگ‌ها و CSV آن‌ها، کاربرِ همان زمان به‌جای آدرس می‌آید و فهرست‌ها کاربر می‌شمارند. آدرس با یک کلیک دیده می‌شود، و جایی که کاربری معلوم نیست همان می‌ماند. فقط نمایش عوض می‌شود، برای هر کسی که اجازهٔ دیدن نام‌ها را دارد.'],
  'nm.firstWait': ['Possible once the names have come whole one time.', 'وقتی ممکن است که نام‌ها یک بار کامل آمده باشند.'],
  'nm.failing':   ['Nothing has come since %t: %w', 'از %t چیزی نیامده: %w'],
  'nm.list':      ['The list of all open ones, at %t: %w', 'فهرست همهٔ بازها، در %t: %w'],
  'nm.skipped':   ['%n rows did not have the agreed shape and were left out.', '%n ردیف شکل قرارشده را نداشت و کنار گذاشته شد.'],
  'nm.askOff':    ['Stop fetching and showing names?', 'گرفتن و نشان دادن نام‌ها متوقف شود؟'],
  'nm.askForget': ['Delete the stored names too? They cannot be brought back from here.', 'نام‌های ذخیره‌شده هم پاک شوند؟ از اینجا برنمی‌گردند.'],
  'nm.off':       ['Switch off', 'خاموش کن'],
  'nm.forget':    ['Delete the names', 'پاک کردن نام‌ها'],
  'nm.stored':    ['It is off, and the names that were fetched are still stored here (%s).', 'خاموش است، ولی نام‌هایی که گرفته شده هنوز اینجا ذخیره‌اند (%s).'],
  'nm.forgotten': ['The stored names were deleted.', 'نام‌های ذخیره‌شده پاک شدند.'],
  'nm.askRemove': ['Remove the address and the token of %u?', 'آدرس و توکن %u حذف شود؟'],
  'nm.removed':   ['Removed.', 'حذف شد.'],
  'nm.other':     ['Change the address or the token', 'تغییر آدرس یا توکن'],
  'nm.add':       ['Set it up', 'تنظیم'],
  'nm.s.health':  ['Reached', 'در دسترس'], 'nm.s.clock': ['Clock', 'ساعت'],
  'nm.s.changes': ['Changes', 'تغییرات'], 'nm.s.current': ['Open now', 'بازهای الان'],
  'nm.s.token':   ['Token', 'توکن'], 'nm.s.denied': ['Not let in', 'راه داده نشد'], 'nm.s.shape': ['Shape of the answer', 'شکل جواب'],
  'nm.s.answer':  ['Answer', 'جواب'], 'nm.s.down': ['Not reached', 'در دسترس نیست'], 'nm.s.cursor': ['Cursor', 'نشانگر'],
  'wh.title':     ['Webhook for alerts', 'وب‌هوک هشدارها'],
  'wh.help':      ['One other system is told when a problem begins, gets worse or is over, signed with a secret. Every 5 minutes it also gets a heartbeat: when those stop, this server or its network is down. What is not received is tried again for 24 hours.',
                   'یک سیستم دیگر خبردار می‌شود که مشکلی شروع، بدتر یا تمام شده، با امضای یک کلید مخفی. هر ۵ دقیقه یک پیام «زنده‌ام» هم می‌گیرد: وقتی قطع شود، این سرور یا شبکه‌اش از کار افتاده. آنچه نرسد تا ۲۴ ساعت دوباره فرستاده می‌شود.'],
  'wh.url':       ['Address', 'آدرس'],
  'wh.other':     ['Another address', 'آدرس دیگر'],
  'wh.none':      ['No system is told about problems.', 'هیچ سیستمی از مشکل‌ها خبردار نمی‌شود.'],
  'wh.last':      ['Last received', 'آخرین دریافت'],
  'wh.notYet':    ['nothing yet', 'هنوز هیچ'],
  'wh.waiting':   ['Waiting', 'در انتظار'],
  'wh.failing':   ['Not received since %t: %w', 'از %t دریافت نشده: %w'],
  'wh.test':      ['Send a test', 'ارسال آزمایشی'],
  'wh.tested':    ['Received, in %m ms.', 'در %m میلی‌ثانیه دریافت شد.'],
  'wh.newSecret': ['New secret', 'کلید تازه'],
  'wh.left':      ['The webhook has a new secret. It came after this place was left, so it is not shown: make another one with “New secret”.',
                   'وب‌هوک کلید تازه دارد. چون بعد از ترک این بخش رسید نشان داده نمی‌شود: با «کلید تازه» یکی دیگر بساز.'],
  'wh.secret':    ['The secret that signs each message.', 'کلید مخفی که هر پیام را امضا می‌کند.'],
  'wh.askSecret': ['Make a new secret? The other system refuses every message until it has the new one.', 'کلید تازه ساخته شود؟ تا سیستم دیگر کلید تازه را نداشته باشد همهٔ پیام‌ها را رد می‌کند.'],
  'wh.askRemove': ['Remove the webhook? Nothing is sent any more, and what waits is dropped.', 'وب‌هوک حذف شود؟ دیگر چیزی فرستاده نمی‌شود و آنچه منتظر است دور ریخته می‌شود.'],
  'wh.askReplace': ['Send to the new address instead of %u? What waits for the old one is dropped.', 'به‌جای %u به آدرس تازه فرستاده شود؟ آنچه منتظر آدرس قبلی است دور ریخته می‌شود.'],
  'wh.removed':   ['The webhook was removed.', 'وب‌هوک حذف شد.'],
  'tg.title':     ['Telegram', 'تلگرام'],
  'tg.help':      ['A bot of yours writes into a group when something is wrong: critical at once and with sound, a warning silently and only when it lasts. When it is over, the same message says so. The dashboard only sends: it never reads the group, so several servers can share one bot and one group. No message has a user’s name, phone number or address in it. When the tunnel is down, Telegram cannot be reached either: then one message comes afterwards.',
                   'ربات خودت وقتی مشکلی هست در گروه می‌نویسد: بحرانی همان لحظه و با صدا، هشدار بی‌صدا و فقط اگر ادامه پیدا کند. وقتی تمام شد، همان پیام می‌گوید. داشبورد فقط می‌فرستد و هیچ‌وقت گروه را نمی‌خواند؛ پس چند سرور می‌توانند یک ربات و یک گروه مشترک داشته باشند. در هیچ پیامی نام، شماره یا آدرس کاربر نیست. وقتی تونل قطع است به تلگرام هم راهی نیست: آن وقت بعد از وصل شدن یک پیام می‌آید.'],
  'tg.none':      ['Not set up: nothing is sent to Telegram.', 'تنظیم نشده: چیزی به تلگرام فرستاده نمی‌شود.'],
  'tg.token':     ['Token of the bot', 'توکن ربات'],
  'tg.tokenHint': ['From @BotFather in Telegram. It is kept on this server for root only and never shown again.', 'از ‎@BotFather در تلگرام. روی همین سرور فقط برای root نگه داشته می‌شود و دیگر نشان داده نمی‌شود.'],
  'tg.chat':      ['Group ID', 'شناسهٔ گروه'],
  'tg.chatHint':  ['Paste the link of any message there: in Telegram, press and hold the message, then Copy link.', 'لینک هر پیام آن گروه را بچسبان: در تلگرام پیام را نگه دار، بعد «کپی لینک».'],
  'tg.lang':      ['Language of the messages', 'زبان پیام‌ها'],
  'tg.asPage':    ['as the dashboard', 'مثل داشبورد'],
  'tg.zone':      ['Time zone', 'منطقهٔ زمانی'],
  'tg.link':      ['Public address of the dashboard', 'آدرس عمومی داشبورد'],
  'tg.linkHint':  ['Empty: no link in the messages.', 'خالی: پیام‌ها لینک ندارند.'],
  'tg.quiet':     ['Quiet hours', 'ساعت‌های آرام'],
  'tg.quietOn':   ['Warnings wait until these hours are over', 'هشدارها تا پایان این ساعت‌ها صبر کنند'],
  'tg.quietHint': ['Then one message lists those that are still there. Critical is always sent.', 'بعد یک پیام آن‌هایی را که هنوز هستند فهرست می‌کند. بحرانی همیشه فرستاده می‌شود.'],
  'tg.from':      ['from', 'از'], 'tg.to': ['to', 'تا'], 'tg.off': ['off', 'خاموش'],
  'tg.whatHint':  ['Critical: at once, with sound. Warning: silently, when it has lasted %n minutes. Only History: not sent. History itself has all of them, whatever is chosen here.', 'بحرانی: همان لحظه و با صدا. هشدار: بی‌صدا، وقتی %n دقیقه ادامه پیدا کند. فقط تاریخچه: فرستاده نمی‌شود. خود تاریخچه همه را دارد، هر چه اینجا انتخاب شود.'],
  'tg.g3':        ['Critical', 'بحرانی'], 'tg.g2': ['Warning', 'هشدار'], 'tg.g1': ['Only History', 'فقط تاریخچه'], 'tg.g0': ['Never send', 'هرگز نفرست'],
  'tg.onoff':     ['Send alerts to Telegram', 'فرستادن هشدارها به تلگرام'],
  'tg.last':      ['Last arrived', 'آخرین رسیده'],
  'tg.failing':   ['Nothing has gone out since %t: %w', 'از %t چیزی فرستاده نشده: %w'],
  'tg.gone':      ['A topic does not exist any more. Its messages go to the group without a topic. Correct it below, or make the topic again and send a test.', 'یک تاپیک دیگر وجود ندارد. پیام‌هایش بدون تاپیک به گروه می‌رود. پایین اصلاحش کن، یا تاپیک را دوباره بساز و پیام آزمایشی بفرست.'],
  'tg.moved':     ['The group %a became a supergroup and has a new ID: %b.', 'گروه %a سوپرگروه شده و شناسهٔ تازه دارد: %b.'],
  'tg.useIt':     ['Use the new ID', 'شناسهٔ تازه را بگذار'],
  'tg.askChat':   ['Send to the group %n from now on? What is open now is sent there anew.', 'از این به بعد به گروه %n فرستاده شود؟ آنچه الان باز است آنجا دوباره فرستاده می‌شود.'],
  'tg.noTopic':   ['no topic', 'بدون تاپیک'], 'tg.inTopic': ['topic %n', 'تاپیک %n'],
  'tg.s1':        ['Bot', 'ربات'], 'tg.s2': ['Group', 'گروه'], 'tg.s3': ['Topics', 'تاپیک‌ها'], 'tg.s4': ['Test', 'آزمایش'], 'tg.s5': ['What is sent', 'چه چیزی فرستاده شود'],
  'tg.topicsHint': ['A group without topics needs nothing here. A row without a topic goes to that of “All other alerts”.', 'گروه بدون تاپیک اینجا چیزی لازم ندارد. ردیف بی‌تاپیک به تاپیک «بقیهٔ هشدارها» می‌رود.'],
  'tg.colKind':   ['Kind of alert', 'نوع هشدار'], 'tg.colWhat': ['What belongs to it', 'چه چیزهایی'],
  'tg.colTopic':  ['Topic: number or link', 'تاپیک: شماره یا لینک'], 'tg.colOther': ['Another group', 'گروه دیگر'],
  'tg.colTest':   ['Last test', 'آخرین آزمایش'], 'tg.colEvent': ['Kind of event', 'نوع رویداد'],
  'tg.showOther': ['A kind in another group', 'یک نوع در گروه دیگر'], 'tg.hideOther': ['Hide the other group', 'پنهان کردن گروه دیگر'],
  'tg.whatCrit':  ['whatever is critical, of every kind', 'هر چه بحرانی است، از هر نوع'],
  'tg.whatRest':  ['every kind without a topic of its own', 'هر نوعی که تاپیک خودش را ندارد'],
  'tg.andMore':   ['and %n more', 'و %n مورد دیگر'],
  'tg.testRow':   ['Test', 'آزمایش'],
  'tg.testingOne': ['Writing there…', 'در حال نوشتن به آنجا…'],
  'tg.notTested': ['not tested yet', 'هنوز آزمایش نشده'],
  'tg.allArrived': ['every test arrived', 'همهٔ آزمایش‌ها رسید'], 'tg.someNot': ['a test did not arrive', 'یک آزمایش نرسید'],
  'tg.done':      ['set', 'تنظیم شده'],
  'tg.ownTopic':  ['%a of %b have a topic', '%a از %b تاپیک دارند'],
  'tg.tryHint':   ['One message goes to every topic. It says which alerts belong there.', 'به هر تاپیک یک پیام می‌رود. پیام می‌گوید کدام هشدارها مال آنجاست.'],
  'tg.linkBoth':  ['From the link: group %g, topic %n.', 'از لینک: گروه %g، تاپیک %n.'],
  'tg.linkGroup': ['From the link: group %g.', 'از لینک: گروه %g.'],
  'tg.linkTopic': ['From the link: topic %n.', 'از لینک: تاپیک %n.'],
  'tg.linkOther': ['That link is of another group, %g: this kind goes there.', 'آن لینک مال گروه دیگری است، %g: این نوع به آنجا می‌رود.'],
  'tg.linkMaybe': ['The link names its group %g. If that is the group of step 2, topic %n is right.', 'لینک گروهش را %g می‌نامد. اگر همان گروه مرحلهٔ ۲ است، تاپیک %n درست است.'],
  'tg.linkWrong': ['That link is of another group, %g. This row goes to the group of step 2.', 'آن لینک مال گروه دیگری است، %g. این ردیف به گروه مرحلهٔ ۲ می‌رود.'],
  'tg.linkNoTopic': ['There is no topic in that link. Copy the link of a message inside the topic.', 'در آن لینک تاپیکی نیست. لینک یک پیام از داخل تاپیک را کپی کن.'],
  'tg.linkInvite': ['That is an invitation. Copy the link of a message in the group instead.', 'این لینک دعوت است. به‌جایش لینک یک پیام داخل گروه را کپی کن.'],
  'tg.make':      ['Create the %n missing topics for me…', '%n تاپیک باقی‌مانده را برایم بساز…'],
  'tg.makeNone':  ['Every row has its topic', 'هر ردیف تاپیک خودش را دارد'],
  'tg.askMake':   ['The bot makes these topics in the group %g and fills in their numbers:', 'ربات این تاپیک‌ها را در گروه %g می‌سازد و شماره‌ها را پر می‌کند:'],
  'tg.askMakeRight': ['For this the bot must be an admin of the group who may manage topics.', 'برای این کار ربات باید مدیر گروه باشد و اجازهٔ مدیریت تاپیک‌ها را داشته باشد.'],
  'tg.askMakePair': ['The other server does not hear of them: tick Telegram in “Same on both servers” first, or it may make its own.', 'سرور دیگر خبردار نمی‌شود: اول در «یکسان روی هر دو سرور» تلگرام را تیک بزن، وگرنه شاید تاپیک‌های خودش را بسازد.'],
  'tg.makeYes':   ['Make %n topics', '%n تاپیک بساز'],
  'tg.saveFirst': ['Save first: the bot works with what is saved.', 'اول ذخیره کن: ربات با آنچه ذخیره شده کار می‌کند.'],
  'tg.saveAll':   ['Save all changes', 'ذخیرهٔ همهٔ تغییرها'],
  'tg.unsaved':   ['Not saved yet: %w', 'هنوز ذخیره نشده: %w'],
  'tg.allSaved':  ['Everything is saved.', 'همه چیز ذخیره شده.'],
  'tg.find':      ['Filter', 'فیلتر'], 'tg.onlyOwn': ['Only what I changed', 'فقط تغییرهای من'],
  'tg.reset':     ['Back to the defaults', 'برگشت به پیش‌فرض‌ها'],
  'tg.all':       ['all', 'همه'], 'tg.allTo': ['%g: all to %w', '%g: همه به %w'],
  'tg.shownTo':   ['%g: the %n shown here to %w', '%g: %n مورد این فهرست به %w'],
  'tg.wasDefault': ['default: %w', 'پیش‌فرض: %w'],
  'tg.gradesOwn': ['%n differ from the defaults', '%n مورد با پیش‌فرض فرق دارد'], 'tg.gradesDefault': ['as by default', 'مثل پیش‌فرض'],
  'tg.noKind':    ['No kind of event fits.', 'هیچ نوع رویدادی نمی‌خواند.'],
  'tg.looks':     ['How a message looks', 'شکل یک پیام'],
  'tg.critShort': ['Everything critical', 'همهٔ بحرانی‌ها'], 'tg.rest': ['All other alerts', 'بقیهٔ هشدارها'],
  'tg.test':      ['Send a test message', 'ارسال پیام آزمایشی'],
  'tg.testing':   ['Writing to every place…', 'در حال نوشتن به همهٔ جاها…'],
  'tg.arrivedOf': ['%a of %b test messages arrived.', '%a پیام از %b پیام آزمایشی رسید.'],
  'tg.saved':     ['Saved. Send a test message now, to see that it arrives.', 'ذخیره شد. حالا یک پیام آزمایشی بفرست تا ببینی می‌رسد.'],
  'tg.askRemove': ['Remove the bot and the group? Nothing is sent any more, and what waits is dropped. The grades stay.', 'ربات و گروه حذف شوند؟ دیگر چیزی فرستاده نمی‌شود و آنچه منتظر است دور ریخته می‌شود. درجه‌ها می‌مانند.'],
  'tg.removed':   ['Removed.', 'حذف شد.'],
  'hc.telegram?': ['Whether the messages arrive: is Telegram reached, does it take them, and does each topic still exist. Never a problem of this server itself.', 'پیام‌ها می‌رسند یا نه: تلگرام در دسترس است، پیام‌ها را می‌پذیرد، و هر تاپیک هنوز وجود دارد. هیچ‌وقت مشکل خود این سرور نیست.'],
  'nb.title':     ['Neighbour', 'همسایه'],
  'nb.help':      ['The server beside this one, over the private network. Every minute it gets one ping, and when that is not answered its dashboard is asked. After 3 failures in a row there is a critical alert. Where the two dashboards are paired, each also tells the other when its way out is down, and the other one sends that to Telegram.',
                   'سرور کناری، از راه شبکهٔ خصوصی. هر دقیقه یک پینگ می‌گیرد و اگر جواب نداد از داشبوردش پرسیده می‌شود. بعد از ۳ بار پشت سر هم بی‌جواب، هشدار بحرانی می‌آید. اگر دو داشبورد با هم جفت باشند، هر کدام قطع شدن راه خروجش را هم به دیگری می‌گوید و آن یکی به تلگرام می‌فرستد.'],
  'nb.cannot':    ['When both servers share one tunnel and it fails, neither can send. The message comes when the tunnel is open again.', 'اگر هر دو سرور یک تونل مشترک داشته باشند و قطع شود، هیچ‌کدام نمی‌تواند بفرستد. پیام بعد از وصل شدن تونل می‌آید.'],
  'nb.none':      ['No neighbour: no other server is asked.', 'همسایه‌ای نیست: از سرور دیگری پرسیده نمی‌شود.'],
  'nb.host':      ['Its private address', 'آدرس خصوصی‌اش'],
  'nb.port':      ['Port of its dashboard', 'پورت داشبوردش'],
  'nb.state':     ['State', 'وضعیت'],
  'nb.there':     ['answers', 'جواب می‌دهد'], 'nb.gone': ['does not answer', 'جواب نمی‌دهد'], 'nb.unsure': ['not known yet', 'هنوز معلوم نیست'],
  'nb.seen':      ['last answer: %t', 'آخرین جواب: %t'],
  'nb.tells':     ['Way out of the pair', 'راه خروج جفت'],
  'nb.notPaired': ['not known: the two dashboards are not paired', 'معلوم نیست: دو داشبورد با هم جفت نیستند'],
  'nb.wayOpen':   ['open', 'باز'], 'nb.wayDown': ['down since %t', 'از %t قطع'],
  'nb.older':     ['Its dashboard is an older version that does not know this yet: update it.', 'داشبوردش نسخهٔ قدیمی‌تری است که این را نمی‌شناسد: به‌روزش کن.'],
  'nb.sameExit':  ['Both servers go out with the same address, so they probably share one tunnel.', 'هر دو سرور با یک آدرس بیرون می‌روند، پس احتمالاً یک تونل مشترک دارند.'],
  'nb.test':      ['Ask it now', 'همین حالا بپرس'],
  'nb.tPing':     ['A ping', 'پینگ'], 'nb.tWeb': ['Its dashboard', 'داشبوردش'], 'nb.tTold': ['It hears what this server says', 'حرف این سرور را می‌شنود'],
  'of.near':      ['%n is paired, but nobody watches whether it is up.', '%n جفت شده، ولی کسی نگاه نمی‌کند که روشن است یا نه.'],
  'of.nearDo':    ['Watch it', 'زیر نظر بگیر'],
  'of.nearHint':  ['This server then asks %a every minute, and says so when it does not answer.', 'آن وقت این سرور هر دقیقه از %a می‌پرسد و اگر جواب نداد خبر می‌دهد.'],
  'of.nearHand':  ['It needs a private address, which the pairing does not have.', 'یک آدرس خصوصی لازم دارد که در جفت‌شدن نیامده.'],
  'of.nearSet':   ['Set it up', 'تنظیمش کن'],
  'of.alerts':    ['No alerts are sent anywhere yet.', 'هنوز هشداری به جایی فرستاده نمی‌شود.'],
  'of.alertsHint':['Problems are only on this page. Telegram or a webhook can tell you.', 'مشکل‌ها فقط در همین صفحه‌اند. تلگرام یا وب‌هوک می‌تواند خبرت کند.'],
  'of.no':        ['Not needed', 'لازم نیست'],
  'au.ofNo':      ['Offer declined', 'رد پیشنهاد'],
  'nb.saved':     ['Saved. It is asked every minute.', 'ذخیره شد. هر دقیقه از آن پرسیده می‌شود.'],
  'nb.askRemove': ['Remove %n? It is not asked any more.', '%n حذف شود؟ دیگر از آن پرسیده نمی‌شود.'],
  'nb.removed':   ['Removed.', 'حذف شد.'],
  'au.tgSet':     ['Telegram set', 'تنظیم تلگرام'], 'au.tgHow': ['What Telegram is told', 'آنچه به تلگرام گفته می‌شود'],
  'au.samePart':  ['From the other server: %p', 'از سرور دیگر: %p'], 'au.sameTake': ['A limit taken in again', 'یکسان شدن دوبارهٔ یک حد'],
  'au.pAccounts': ['Accounts', 'حساب‌ها'], 'au.pDecisions': ['Decisions', 'تصمیم‌ها'], 'au.pTests': ['Game tests', 'آزمایش بازی‌ها'], 'au.pSystem': ['User system', 'سیستم کاربران'], 'au.pLimits': ['Limits', 'حدها'],
  'au.sameOn':    ['Kept the same on both', 'یکسان روی هر دو'], 'au.sameOff': ['Not the same any more', 'دیگر یکسان نیست'], 'au.sameNow': ['Synced now', 'یکسان کردن همان لحظه'],
  'au.sameLook':  ['Looked at the other’s settings', 'دیدن تنظیمات سرور دیگر'], 'au.sameLeave': ['A limit left out', 'کنار گذاشتن یک حد'], 'au.sameSettle': ['A limit decided', 'تصمیم دربارهٔ یک حد'],
  'au.sameBack':  ['Put back', 'برگرداندن'], 'au.sameReplaced': ['Gave way to the other server', 'جایش را به سرور دیگر داد'],
  'au.updPeer':   ['Update of the other dashboard', 'به‌روزرسانی داشبورد دیگر'], 'au.peerUpd': ['Updated by the other server', 'به‌روزرسانی از سرور دیگر'], 'au.peerUpdates': ['Updates from the other server', 'اجازهٔ به‌روزرسانی از سرور دیگر'],
  'au.peerView':  ['Showing data on the other dashboard', 'نشان دادن داده‌ها در داشبورد دیگر'],
  'au.peerSame':  ['Taking part in “Same on both”', 'شرکت در «یکسان روی هر دو»'],
  'au.tgTopics': ['Telegram topics made', 'ساختن تاپیک‌های تلگرام'], 'au.tgRemove':  ['Telegram removed', 'حذف تلگرام'], 'au.tgTest': ['Telegram test', 'آزمایش تلگرام'],
  'au.nbSet':     ['Neighbour set', 'تنظیم همسایه'], 'au.nbRemove': ['Neighbour removed', 'حذف همسایه'], 'au.nbTest': ['Neighbour asked', 'پرسیدن از همسایه'],
  'au.peerWay':   ['Way out of the other server', 'راه خروج سرور دیگر'],
  'rf.title':     ['Reference servers', 'سرورهای مرجع'],
  'rf.help':      ['Another server that runs this dashboard and is not the pair of this one. The two domain lists are compared; nothing is copied, in either direction. The token is made there, in Settings, and needs only <code>domains:read</code>.',
                   'سرور دیگری که همین داشبورد را دارد و جفت این سرور نیست. دو لیست دامنه مقایسه می‌شوند؛ چیزی در هیچ جهتی کپی نمی‌شود. توکن را آنجا در تنظیمات بساز؛ فقط <code>domains:read</code> لازم دارد.'],
  'rf.none':      ['No reference server.', 'سرور مرجعی نیست.'],
  'rf.last':      ['Last comparison', 'آخرین مقایسه'],
  'rf.notYet':    ['not compared yet', 'هنوز مقایسه نشده'],
  'rf.same':      ['the same names', 'نام‌ها یکسان'],
  'rf.lines':     ['the same names, %n of them on another line', 'نام‌ها یکسان، %n تا با خط متفاوت'],
  'rf.differ':    ['names only here: %a, only there: %b', 'نام فقط اینجا: %a، فقط آنجا: %b'],
  'rf.failed':    ['The last try, at %t, did not work: %w', 'آخرین تلاش، در %t، انجام نشد: %w'],
  'rf.adminSees': ['an admin sees why', 'دلیلش را مدیر می‌بیند'],
  'rf.auto':      ['Every night', 'هر شب'],
  'rf.addTitle':  ['Add a reference server', 'افزودن سرور مرجع'],
  'rf.url':       ['Its dashboard', 'داشبوردش'],
  'rf.token':     ['A token made there', 'توکنی که آنجا ساخته شده'],
  'rf.add':       ['Check and add', 'بررسی و افزودن'],
  'rf.asking':    ['Asking it for its list…', 'در حال گرفتن لیستش…'],
  'rf.added':     ['%n was added.', '%n اضافه شد.'],
  'rf.removed':   ['%n was removed.', '%n حذف شد.'],
  'rf.askRemove': ['Remove %n? It is not compared any more.', '%n حذف شود؟ دیگر مقایسه نمی‌شود.'],
  'rf.compare':   ['Compare with a reference server', 'مقایسه با سرور مرجع'],
  'rf.which':     ['Which one', 'کدام'],
  'rf.go':        ['Compare', 'مقایسه'],
  'rf.otherLines': ['The same names on another line: %n (this server’s first)', 'نام‌های یکسان با خط متفاوت: %n (اول خط این سرور)'],
  'rf.more':      ['And %n more.', 'و %n تای دیگر.'],
  'hc.references':  ['Reference servers', 'سرورهای مرجع'],
  'hc.references?': ['How this domain list compared with those of the reference servers. For information: never a problem of this server.',
                     'نتیجهٔ مقایسهٔ این لیست دامنه با لیست سرورهای مرجع. فقط برای اطلاع: هیچ‌وقت مشکل این سرور نیست.'],
  'au.userAdd':    ['User added', 'افزودن کاربر'],
  'au.userRemove': ['User removed', 'حذف کاربر'],
  'au.userOff':    ['User disabled', 'غیرفعال کردن کاربر'],
  'au.userOn':     ['User enabled', 'فعال کردن کاربر'],
  'au.userPass':   ['New password for a user', 'رمز تازه برای کاربر'],
  'au.userRole':   ['User’s role changed', 'تغییر نقش کاربر'],
  'au.tokenAdd':   ['API token made', 'ساخت توکن API'],
  'au.tokenExtend': ['API token extended', 'تمدید توکن API'],
  'au.tokenRevoke': ['API token revoked', 'باطل کردن توکن API'],
  'au.tokenUse':   ['API token refused', 'رد شدن توکن API'],
  'au.hookSet':    ['Webhook set', 'تنظیم وب‌هوک'],
  'au.hookRemove': ['Webhook removed', 'حذف وب‌هوک'],
  'au.hookSecret': ['New webhook secret', 'کلید تازهٔ وب‌هوک'],
  'au.hookTest':   ['Webhook test', 'آزمایش وب‌هوک'],
  'au.refAdd':     ['Reference server added', 'افزودن سرور مرجع'],
  'au.refRemove':  ['Reference server removed', 'حذف سرور مرجع'],
  'au.refAuto':    ['Nightly comparison switched', 'تغییر مقایسهٔ شبانه'],
  'au.plannedOn':  ['Planned work begun', 'شروع کار برنامه‌ریزی‌شده'],
  'au.plannedOff': ['Planned work ended', 'پایان کار برنامه‌ریزی‌شده'],
  'au.noteAdd':    ['Note on a problem', 'یادداشت روی یک مشکل'],
  'au.noteRemove': ['Note removed', 'حذف یادداشت'],

  'events.certificate': ['HTTPS certificate', 'گواهی HTTPS'],
  'pb.before':    ['What happened before?', 'قبلش چه شد؟'],
  'pb.loading':   ['Looking…', 'در حال خواندن…'],
  'pb.started':   ['%u was started again', '%u دوباره راه‌اندازی شد'],
  'pb.off':       ['This dashboard was off from %a to %b: what happened then is not known.',
                   'این داشبورد از %a تا %b خاموش بود: معلوم نیست در این مدت چه شد.'],
  'pb.began':     ['%p: began', '%p: شروع شد'],
  'pb.ended':     ['%p: ended', '%p: تمام شد'],
  'pb.lost':      ['Ping to %t: %l of %s lost, %a to %b', 'پینگ %t: %l از %s گم شد، %a تا %b'],
  'pb.earlier':   ['%a before the problem', '%a قبل از مشکل'],
  'pb.nothing':   ['In the hour before it nothing was changed on this dashboard, no service was started, and no other problem or lost ping was seen.',
                   'در یک ساعت قبل از آن، در این داشبورد چیزی تغییر نکرد، سرویسی راه‌اندازی نشد و مشکل دیگر یا پینگ گم‌شده‌ای دیده نشد.'],
  'pb.noCause':   ['The hour before it, the latest first. That something came before does not mean that it was the cause.',
                   'یک ساعت قبل از آن، تازه‌ترین‌ها اول. این که چیزی قبل از مشکل بوده، یعنی لزوماً علتش نبوده.'],
  'pb.tooOld':    ['This was too long ago: changes, service starts and pings of that time are not kept any more, or not all of them.',
                   'خیلی وقت گذشته: تغییرها، راه‌اندازی سرویس‌ها و پینگ‌های آن زمان دیگر نگه‌داری نمی‌شوند، یا نه همه‌شان.'],
  'pb.more':      ['There was more than fits here: the rest is in the audit log.', 'بیشتر از این بود: بقیه در گزارش کارهاست.'],
  'pb.notes':     ['Notes', 'یادداشت‌ها'],
  'pb.notesN':    ['Notes (%n)', 'یادداشت‌ها (%n)'],
  'pb.noNotes':   ['Nobody has written anything yet.', 'هنوز کسی چیزی ننوشته.'],
  'pb.write':     ['Who looks at it, what it was, what helped. It is shown again when this problem comes back.',
                   'چه کسی پیگیر است، چه بود، چه کمک کرد. اگر این مشکل برگردد دوباره نشان داده می‌شود.'],
  'pb.save':      ['Save note', 'ذخیرهٔ یادداشت'],
  'pb.drop':      ['Remove', 'حذف'],
  'pb.dropSure':  ['Remove for good', 'حذف برای همیشه'],
  'pb.earlierTime': ['an earlier time', 'دفعهٔ قبل'],

  'pw.open':      ['Planned work…', 'کار برنامه‌ریزی‌شده…'],
  'pw.change':    ['Change', 'تغییر'],
  'pw.reopen':    ['Change planned work…', 'تغییر کار برنامه‌ریزی‌شده…'],
  'pw.begin':     ['Begin', 'شروع'],
  'pw.end':       ['End now', 'پایان همین حالا'],
  'pw.until':     ['Planned work until %t', 'کار برنامه‌ریزی‌شده تا %t'],
  'pw.means':     ['Problems are recorded, but no message is sent.', 'مشکل‌ها ثبت می‌شوند، ولی پیامی فرستاده نمی‌شود.'],
  'pw.about':     ['For a restart or an upgrade: until it ends, problems are recorded and shown here, but nobody is sent a message. It ends by itself, after 4 hours at the latest; what is still wrong then is told. Everybody sees it on every page, and it is in the audit log.',
                   'برای راه‌اندازی دوباره یا ارتقا: تا پایانش مشکل‌ها ثبت و اینجا نشان داده می‌شوند، ولی پیامی برای کسی نمی‌رود. خودش تمام می‌شود، حداکثر بعد از ۴ ساعت؛ هر مشکلی که آن وقت مانده باشد خبر داده می‌شود. همه آن را در همهٔ صفحه‌ها می‌بینند و در گزارش کارها ثبت می‌شود.'],
  'pw.for':       ['For', 'به مدت'],
  'pw.min':       ['%n minutes', '%n دقیقه'],
  'pw.same':      ['its end stays: %t', 'پایانش همان: %t'],
  'pw.hour':      ['1 hour', '۱ ساعت'],
  'pw.hours':     ['%n hours', '%n ساعت'],
  'pw.why':       ['Why', 'چرا'],
  'pw.example':   ['for example: new kernel, restart', 'مثلاً: هستهٔ تازه، راه‌اندازی دوباره'],
};

/* The language, the numbers and the times are common.js's. */
const t = translator(STR);

const recentWord = () => (whoFirst() ? t('dbg.recentUsers') : t('dbg.recentPh'));
function applyLang() {
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANG === 'fa' ? 'rtl' : 'ltr';
  B.dataset.lang = LANG;
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    /* Another word while users are shown instead of addresses. */
    el.textContent = t(whoFirst() && el.dataset.i18nUser || el.dataset.i18n);
  });
  document.querySelectorAll('[data-i18n-html]').forEach((el) => {
    el.innerHTML = t(el.dataset.i18nHtml);
  });
  document.querySelectorAll('[data-i18n-ph]').forEach((el) => {
    el.placeholder = t(el.dataset.i18nPh);
  });
  document.querySelectorAll('[data-i18n-title]').forEach((el) => {
    el.title = t(el.dataset.i18nTitle);
  });
  document.querySelectorAll('[data-i18n-label]').forEach((el) => {
    el.setAttribute('aria-label', t(el.dataset.i18nLabel));
  });
  helpWords();
  document.querySelectorAll('.seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.lang === LANG);
    b.setAttribute('aria-pressed', String(b.dataset.lang === LANG));
  });
  document.querySelectorAll('#logWhich option[data-unit]').forEach((o) => {
    o.textContent = t('logs.journal', { u: o.dataset.unit });
  });
  const known = $('dbgKnown');
  if (known && known.options.length) known.options[0].textContent = recentWord();
  $('peerPasteHint').textContent = t('peer.pasteHint');
  $('peerProbe').textContent = t('peer.probe') + ' ' + PEER_NAME;
  redrawAll();
  announce('redraw');
}

/** Tell the overview and the strip that something they show has changed. */
function announce(what, detail) {
  document.dispatchEvent(new CustomEvent('sd:' + what, { detail }));
}

document.querySelectorAll('.seg-btn').forEach((b) => {
  b.addEventListener('click', () => {
    LANG = b.dataset.lang;
    prefs.set('sd_lang', LANG);
    applyLang();
  });
});

/* ================= theme ================= */
bindTheme($('themeBtn'));
bindMotion($('motionBtn'));

/* ================= helpers ================= */
/** A table cell with a time in it; in full, and how long ago, on hover.
 *  `leads`: { ip, to } of timeTd(), where the time leads to Logs. */
function timeCell(ts, leads) {
  if (!ts) return '<td>-</td>';
  return timeTd(fullTime(ts), leads, t('hc.ago', { a: span(Date.now() / 1000 - ts) }));
}
/** The same for a row of the proxy's log, which brings its own date and time. */
function rowTimeCell(r) {
  return timeTd(r.date ? `${r.date} ${r.time}` : r.time, { ip: r.client_ip });
}

/* ---- a time leads to Logs (1.9.6) ----
 * One pattern for every list: where the activity log has the day of a time,
 * the time itself is a link, with a dotted line under it. With an address
 * (`ip`) it is the complaint check of that address around then; without one,
 * what every address did around then, or in the bar of a chart that ends at
 * `to` (seconds). Its title says which. The account without Logs, and a day
 * that the log does not have, get the time alone. */
const SLICE_MAX_S = 6 * 3600;       // search.MAX_ALL_HOURS of the server
const LOOK_AROUND_S = [300, 600, 1800];     // views.COMPLAINT_WINDOWS
let LOG_DAYS = null;        // { from, days }: the log's own days, which are of UTC
let LOG_DAYS_FOR = '';      // what the status said when they were asked for

function hasLogDay(ts) {
  const day = new Date(ts * 1000).toISOString().slice(0, 10);
  const { from, days } = LOG_DAYS;
  /* The header names the newest thirty; of those before, only the first. */
  return days.includes(day) || (days.length >= 30 && day >= from && day < days[0]);
}

/** The address in Logs of a time written in full, or '' if there is none. */
function logsAt(full, { ip, to } = {}) {
  const m = /^(\d{4}-\d\d-\d\d) (\d\d:\d\d)(:\d\d)?$/.exec(full || '');
  if (!SEES_LOGS || !LOG_DAYS || !m) return '';
  const ts = Date.parse(`${m[1]}T${m[2]}${m[3] || ':00'}Z`) / 1000 - SERVER_TZ;
  if (!hasLogDay(ts) && !(to && hasLogDay(to - 1))) return '';
  if (ip) {
    /* The minute in the middle, and as far around it as the whole bar needs.
       What a complaint check cannot look over is everything of the address
       in just that time. */
    const mid = to ? Math.floor((ts + to) / 120) * 60 : ts, far = to ? Math.max(mid - ts, to - mid) : 0;
    const w = LOOK_AROUND_S.find((x) => x >= far);
    return w ? complaintHref(ip, fullTime(mid, false), to ? { w } : {})
      : logsFind('ip', ip, `${m[1]} ${m[2]}`, fullTime(to, false));
  }
  if (!to) return logsHref('q', `${m[1]} ${m[2]}`);
  if (to - ts > SLICE_MAX_S) return '';
  return logsHref('q', serverDay(to) === m[1] ? `${m[1]} ${m[2]}-${clock(to)}` : `${m[1]} ${m[2]} – ${fullTime(to, false)}`);
}

const inUrl = (full) => full.replace(' ', 'T');
/** A complaint check in Logs; `more`: { site, w }. */
function complaintHref(ip, full, more) {
  const q = new URLSearchParams(more).toString();
  return `#logs/complaint/${encodeURIComponent(ip)}/${encodeURIComponent(inUrl(full))}` + (q ? '?' + q : '');
}
/** A search in Logs of just the time between two; `filters` that are not
 *  named there are off, whatever was chosen in Logs before. */
function logsFind(kind, value, from, to, filters) {
  return `#logs/${kind}/${encodeURIComponent(value)}?`
    + new URLSearchParams({ r: 'custom', from: inUrl(from), to: inUrl(to), ...filters });
}

/** A cell with a time written in full (fullTime(), or the server's own). */
function timeTd(full, leads, more) {
  /* `at`: the time to look at there, where it is another than the one shown. */
  const href = leads ? logsAt(leads.at ? fullTime(leads.at) : full, leads) : '';
  if (!href) return `<td${timeAttrs(full, more)}>${esc(shortTime(full))}</td>`;
  const does = !leads.ip ? (leads.to ? t('at.bar') : t('at.slice'))
    : href.startsWith('#logs/ip/') ? t('at.barOf', { ip: ltr(leads.ip) }) : t('at.complaint', { ip: ltr(leads.ip) });
  return `<td><a class="to-logs mono" href="${esc(href)}"${timeAttrs(full, [more, does].filter(Boolean).join(' · '))}>${esc(shortTime(full))}</a></td>`;
}
/** The time of a bar in the table under the traffic chart. */
function barTimeCell(ts, end) {
  return timeTd(fullTime(ts, false), { to: end, ip: TRAFFIC ? TRAFFIC.client_ip : '' });
}

/** Which days the log has: asked for when the page opens, and again only when
 *  the status says that a day came or went. */
async function loadLogDays(a) {
  if (!SEES_LOGS || !a) return;
  const now = Date.now() / 1000;
  const key = `${a.days_kept} ${a.recording} ${new Date(now * 1000).toISOString().slice(0, 10)}`;
  if (key === LOG_DAYS_FOR) return;
  LOG_DAYS_FOR = key;
  let got = null;
  if (a.days_kept) {
    try {
      const h = await api('/api/activity/header');
      got = { from: (h.kept || {}).from || '', days: (h.sizes || []).map((s) => s.day) };
    } catch (e) {
      if (LOG_DAYS_FOR === key) LOG_DAYS_FOR = '';      // with the next status again
      return;
    }
    if (LOG_DAYS_FOR !== key) return;
  }
  if (JSON.stringify(got) === JSON.stringify(LOG_DAYS)) return;
  LOG_DAYS = got;
  if (!$('fPause').checked) redrawFeed();
  renderClientRows(LAST_CLIENT_ROWS);
  renderUnproxied(LAST_GREPQ);
  renderChanges();
  renderTraffic();
  renderEvents();
  renderAudit();
  announce('feed', []);
}
/* The list is hidden once Logs opens: the keyboard goes on from its top. */
document.addEventListener('click', (e) => {
  if (e.ctrlKey || e.metaKey || e.shiftKey || !(e.target.closest && e.target.closest('.to-logs'))) return;
  /* From the row of a user it is that one's complaint: the address may have
     been somebody else's a minute before. */
  const a = e.target.closest('.to-logs'), row = whoFirst() && a.closest('tr'), of = row && row.querySelector('[data-who-cell] [data-ipm-user]');
  if (of && /^#logs\/complaint\//.test(a.getAttribute('href'))) {
    e.preventDefault();
    location.hash = a.getAttribute('href').replace(/^(#logs\/complaint\/)[^/]+/, (all, to) => to + encodeURIComponent(`user:${of.dataset.ipmUser}`));
  }
  window.addEventListener('hashchange', () => {
    window.scrollTo(0, 0);
    $('tab-logs').focus({ preventScroll: true });
  }, { once: true });
});

/* ---- lists that do not refresh by themselves (1.9.6) ----
 * Beside the reload button stands when the list was read ("updated 14:20",
 * in the element `<name>At`). When the page comes back into view after some
 * minutes, the lists of the open panel are read again, in place: filters,
 * what is typed, open details and the scroll position stay. */
const READ = {};            // name -> { ts, key, error }: the last good reading
const READ_AGAIN_MS = 180000;
/* What each list with fields was last asked for: that is asked again, and not
   what somebody is typing into the fields. */
const LAST_ASKED = {};
const LISTS_OF = { allow: ['allow'], backups: ['bk'], traffic: ['tr'], usage: ['uq'], unusual: ['uu'], groups: ['gu'], groupset: ['gs'], missing: ['mm'], events: ['ev'], audit: ['au', 'reg'] };

function drawRead(name) {
  const r = READ[name];
  $(name + 'At').innerHTML = !r ? '' : t('list.updated', { w: timeSpan(fullTime(r.ts, false)) })
    + (r.error ? ` <span class="warn-text" role="status">${esc(t('list.notAgain', { e: msg(r.error) }))}</span>` : '');
}
/** Read a list. `key`: the question, that is its filters. The same question
 *  failing leaves what is shown, and says so; after another one, the old
 *  answer would stand under the wrong filters, so the error takes its place,
 *  and "loading" if it does not come at once.
 *  `ask`: for a question that is not a GET; `read(soon)`: for more than one, or
 *  for one whose answer comes in parts: `soon(part)` shows one. `state(kind, text)` draws loading and error, `show(answer)` the list. */
async function readList(name, { path, ask, read, key = '', state, show }) {
  const current = asking(name);
  if (!READ[name]) state('loading', '');
  else if (READ[name].key !== key) {
    setTimeout(() => {
      if (!current() || !READ[name] || READ[name].key === key) return;
      delete READ[name];
      state('loading', '');
      drawRead(name);
    }, 300);
  }
  const put = (got) => {
    if (!current()) return;
    READ[name] = { ts: Date.now() / 1000, key, error: '' };
    keepFocus($('tab-' + TAB), () => show(got));
    drawRead(name);
  };
  put.keeps = !!READ[name] && READ[name].key === key;       // what is there stays meanwhile
  let got;
  try {
    got = await (read ? read(put) : api(path, ask));
  } catch (e) {
    if (!current()) return;
    const was = READ[name];
    if (was && was.key === key) was.error = e.said || e.message;
    else { delete READ[name]; state('error', e.message); }
    drawRead(name);
    return;
  }
  put(got);
}
document.addEventListener('visibilitychange', () => {
  const names = LISTS_OF[TAB];
  if (document.hidden || !names) return;
  if (names.some((n) => !READ[n] || Date.now() - READ[n].ts * 1000 >= READ_AGAIN_MS)) TAB_LOADERS[TAB]();
});
function ago(ts) {
  return ts ? span(Date.now() / 1000 - ts) : '-';
}
/** A table that is loading, empty or failed: the state across its row.
 *  `kind`: 'loading' (`lines` rows high), 'error', or empty. */
function emptyRow(cols, text, kind, lines) {
  return `<tr><td colspan="${cols}" class="state-cell">${stateHtml(kind || 'empty', text, lines)}</td></tr>`;
}
/** Nothing here, and what to do about it: a button that brings the keyboard
 *  to the field of `focus`, or clears the filter in it (`clear`). */
function emptyNext(cols, text, words, focus, clear) {
  return `<tr><td colspan="${cols}" class="state-cell">${quietHtml('idle', text,
    `<button class="link" data-next="${focus}"${clear ? ' data-clear="1"' : ''}>${words}</button>`)}</td></tr>`;
}
document.addEventListener('click', (e) => {
  const b = e.target.closest && e.target.closest('[data-next]');
  if (!b) return;
  const field = $(b.dataset.next);
  if (b.dataset.clear) { field.value = ''; field.dispatchEvent(new Event('input', { bubbles: true })); }
  field.focus();
});

/** Two questions of one kind can be answered in the wrong order. Returns a
 *  function that says whether this one is still the last that was asked. */
const ASKED = {};
function asking(kind) {
  const n = ASKED[kind] = (ASKED[kind] || 0) + 1;
  return () => ASKED[kind] === n;
}

/** Every `ms`, `fn` again: only while the page is in view and, if `tabs` are
 *  given, one of those panels is open. Once more when the page comes back
 *  into view, if it is a while since the last time. */
function poll(ms, tabs, fn) {
  let last = 0;
  const shown = () => !document.hidden && (!tabs || tabs.includes(TAB));
  const run = () => { last = Date.now(); fn(); };
  setInterval(() => { if (shown()) run(); }, ms);
  document.addEventListener('visibilitychange', () => { if (shown() && Date.now() - last >= ms) run(); });
  return run;
}

function diffHtml(text) {
  return String(text || '').split('\n').map((l) => {
    const c = l.startsWith('+') && !l.startsWith('+++') ? 'add'
      : l.startsWith('-') && !l.startsWith('---') ? 'del'
      : l.startsWith('@@') ? 'hdr' : '';
    return `<span class="${c}">${esc(l)}</span>`;
  }).join('\n');
}

/* ================= tabs ================= */
/* The address carries the tab (#traffic), so Back, reload and a shared link
   all land where you would expect. */
const TAB_LOADERS = {
  allow: () => { loadAllow(); loadChanges(); loadLast(); },
  backups: () => loadBackups(),
  ports: () => pollPortwatch(),
  peer: () => peerProbe(),
  'service-logs': () => { if ($('logOut').textContent === '—') loadLog(); },
  traffic: () => loadTraffic(LAST_ASKED.tr),
  events: () => loadEvents(),
  audit: () => { loadAudit(LAST_ASKED.au); loadRegistry(LAST_ASKED.reg); },
};
let TAB = '';

/** The place in the menu a panel belongs to: its row of sub-tabs, if any. */
function groupOf(name) {
  const sub = document.querySelector(`.subtab[data-tab="${name}"]`);
  return sub ? sub.parentElement.dataset.group : null;
}
/** Up to 1.8 the Logs place was #activity, and #logs the service logs. The
 *  read-only account has no Logs place: its old link still opens those. */
function routeOf(hash, hasLogs) {
  const route = String(hash || '').replace(/^activity(?=\/|\?|$)/, 'logs');
  return !hasLogs && /^logs(\/|\?|$)/.test(route) ? 'service-logs' : route;
}

function showTab(name) {
  /* A place may take a route after its name: #logs/ip/192.0.2.10. */
  const route = routeOf(name, !!$('tab-logs'));
  name = route.split(/[/?]/)[0];
  if (!$('tab-' + name)) name = 'overview';
  if (name === TAB) {
    if (route !== name) announce('tab', route);
    return;
  }
  TAB = name;
  const group = groupOf(name);
  document.querySelectorAll('.tab').forEach((b) => {
    const on = b.dataset.tab === name;
    b.classList.toggle('active', on);
    if (on) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('.navgrp').forEach((b) => {
    const on = b.dataset.group === group;
    b.classList.toggle('active', on);
    if (on) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('.subtabs').forEach((bar) =>
    bar.classList.toggle('hidden', bar.dataset.group !== group));
  document.querySelectorAll('.panel').forEach((p) =>
    p.classList.toggle('active', p.id === 'tab-' + name));
  const at = location.hash.slice(1);
  if (at !== route && at.split(/[/?]/)[0] !== name) {
    /* An old link is replaced, so that Back does not come through it again. */
    if (/^(activity|logs)(\/|\?|$)/.test(at)) history.replaceState(null, '', '#' + route);
    else location.hash = name;
  }
  tellBoth();
  if (TAB_LOADERS[name]) TAB_LOADERS[name]();
  announce('tab', route.split(/[/?]/)[0] === name ? route : name);
  if (((LAST_STATUS || {}).staleness || {}).settling) renderStatus(LAST_STATUS);
  placeInk();
  once($('tab-' + name), 'enter', 500);
}
/* The panels that can show both servers (both.js). Of the others the line under
   the choice says that they show this one. */
const BOTH_TABS = ['overview', 'debug', 'feed', 'traffic', 'usage', 'groups', 'unusual', 'events', 'logs'];
function tellBoth() {
  const b = document.querySelector(`.subtab[data-tab="${TAB}"], .tab[data-tab="${TAB}"]`), word = b && (b.querySelector('[data-i18n]') || b);
  bothTab(TAB, BOTH_TABS.includes(TAB) ? '' : TAB === 'settings' ? t('grp.settings') : (word ? word.textContent.trim() : '') || TAB);
}
document.addEventListener('sd:lang', tellBoth);
document.addEventListener('sd:both', (e) => {
  /* What was read is of one server, or of both: not under the other choice. */
  if (e.detail === 'choice') Object.values(LISTS_OF).flat().forEach((n) => { if (n !== 'au' && n !== 'reg') { delete READ[n]; asking(n); } });
  if (BOTH_TABS.includes(TAB) && TAB_LOADERS[TAB]) TAB_LOADERS[TAB]();
});
/** The mark behind the open place in the menu goes to it. */
function placeInk() {
  const ink = document.querySelector('.nav-ink'), to = document.querySelector('.side nav > .active');
  if (!ink || !to) return;
  const first = !ink.classList.contains('placed');
  if (first) ink.style.transition = 'none';           // it has come from nowhere
  ink.style.height = `${to.offsetHeight}px`;
  ink.style.transform = `translateY(${to.offsetTop}px)`;
  if (!first) return;
  void ink.offsetWidth;
  ink.style.transition = '';
  ink.classList.add('placed');
}
window.addEventListener('resize', placeInk);
document.addEventListener('sd:redraw', placeInk);
document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => { showTab(btn.dataset.tab); window.scrollTo(0, 0); });
});
/* A place of the menu opens the panel of it last seen, else its first. */
const LAST_IN = {};
document.addEventListener('sd:tab', (e) => {
  const g = groupOf(e.detail);
  if (g) LAST_IN[g] = e.detail;
});
document.querySelectorAll('.navgrp').forEach((btn) => {
  btn.addEventListener('click', () => {
    showTab(LAST_IN[btn.dataset.group] || btn.dataset.first);
    window.scrollTo(0, 0);
  });
});
/** What the phone's top bar says: the place, and the panel in it. */
function tabTitle() {
  const sub = document.querySelector('.subtab.active span');
  const grp = document.querySelector('.navgrp.active span[data-i18n]');
  if (sub && grp) return `${grp.textContent} · ${sub.textContent}`;
  const one = document.querySelector('.side .tab.active span');
  return one ? one.textContent : '';
}

window.addEventListener('hashchange', () => showTab(location.hash.slice(1)));

/* ================= status header ================= */
let LAST_STATUS = null;

function renderStatus(s) {
  if (!s || s.error) return;
  LAST_STATUS = s;
  if (s.names !== undefined) setNames(s.names);
  const d = s.domains || {};
  const srv = s.server || {};
  if (srv.name) $('brandName').textContent = srv.name;
  if (srv.spoof_ip) {
    $('brandSpoof').textContent = srv.spoof_ip;
    $('brandSpoof').title = t('ov.source', { s: srv.spoof_source });
  }

  const banner = $('staleBanner');
  const st = s.staleness || {}, act = s.activate || {};
  /* A change that somebody is just making is for the Domain list only. */
  const later = st.settling && TAB !== 'allow';
  if (act.needed && !later) {
    /* The button lives through the next drawings: one may be about to press it. */
    banner.className = 'banner';
    patch(banner, `<strong>${t('act.title')}</strong> <span>${esc(msg(act.message))}</span>${
      READONLY ? '' : ` <button id="actOpen" class="ghost">${t('act.open')}</button>`}`);
    if ($('actOpen')) $('actOpen').onclick = openActivate;
  } else if (st.stale && !later) {
    banner.className = 'banner';
    banner.innerHTML = `<strong>${t('sv.stale')}</strong> ${esc(msg(st.message))} — ${t('sv.staleExtra')}`;
  } else if (d.error) {
    banner.className = 'banner';
    banner.textContent = d.error;
  } else {
    banner.className = 'banner hidden';
  }
  /* Duplicate or invalid lines are for the Domain list, where they can be
     removed; elsewhere only their number, on its menu item. */
  const odd = (d.duplicates || 0) + (d.invalid || 0), badge = $('allowBadge');
  badge.textContent = odd ? num(odd) : '';
  badge.classList.toggle('hidden', !odd);
  const said = odd ? t('sv.dupInvalid', { d: num(d.duplicates || 0), i: num(d.invalid || 0), p: ltr(d.path) }) : '';
  badge.title = said;
  badge.setAttribute('aria-label', said);

  const cb = $('cfgBanner');
  const warns = s.config_warnings || [];
  if (warns.length) {
    cb.className = 'banner note';
    cb.innerHTML = '<ul>' + warns.map((w) => `<li>${esc(msg(w))}</li>`).join('') + '</ul>';
  } else {
    cb.className = 'banner note hidden';
  }
  announce('status', s);
  loadLogDays(s.activity);
}

/* ================= SSE ================= */
let es = null;
let ES_OPENED = 0;          // when this stream was asked for
let AGAINS = 0;             // streams in a row that the server soon ended again
let LINK_LOST = 0;          // since when no stream has been open
/** `again`: the server ended the last stream, and this one follows. */
function connectSSE(again) {
  if (es) es.close();
  const after = again === true;
  ES_OPENED = Date.now();
  es = new EventSource(BASE + '/events');
  es.addEventListener('open', () => {
    $('sseDot').classList.add('live');
    announce('link', true);
  });
  es.addEventListener('hello', (e) => {
    const h = JSON.parse(e.data), restarted = SERVER_STARTED !== null && h.started !== SERVER_STARTED;
    onHello(h);
    newVersion(h.version);
    announce('hello', { again: after, restarted });
  });
  es.addEventListener('trouble', (e) => onTrouble(JSON.parse(e.data)));
  /* The server has ended this stream, but not itself: after a change of who
     may connect, for one. If this page still may, nothing has happened. Every
     page hears it at the same moment, so they come back spread out over a few
     seconds, and later each time that it happens again soon. */
  es.addEventListener('again', () => {
    es.close();
    AGAINS = after && Date.now() - ES_OPENED < 60000 ? AGAINS + 1 : 0;
    LINK_LOST = LINK_LOST || Date.now();
    setTimeout(() => connectSSE(true), Math.min(30000, (1000 + Math.random() * 2000) * 2 ** AGAINS));
  });
  es.addEventListener('error', () => {
    $('sseDot').classList.remove('live');
    announce('link', false);
    LINK_LOST = LINK_LOST || Date.now();
    if (!FEED_READ && !feedRows.length) { redrawFeed(); announce('feed', []); }
    es.close();
    setTimeout(connectSSE, 4000);
    /* The browser does not say why. If the session has ended, api() leaves. */
    api('/api/changes').catch(() => {});
  });
  es.addEventListener('status', (e) => renderStatus(JSON.parse(e.data)));
  /* A change on trial was kept, undone or ran out: every tab is told. */
  es.addEventListener('trial', (e) => announce('trial', JSON.parse(e.data)));
  es.addEventListener('feed', (e) => onFeed(JSON.parse(e.data)));
  es.addEventListener('unproxied', (e) => onUnproxied(JSON.parse(e.data)));
  es.addEventListener('events', (e) => onEvents(JSON.parse(e.data)));
  es.addEventListener('health', () => announce('health'));
}

/* The server could not read its logs. It tries again and says so each time,
   so silence means that it works again. */
let troubleTimer = null;
function onTrouble(d) {
  $('troubleBanner').className = 'banner';
  $('troubleBanner').textContent = t('feed.trouble', { e: d.message });
  clearTimeout(troubleTimer);
  troubleTimer = setTimeout(() => { $('troubleBanner').className = 'banner hidden'; }, 15000);
}

/** The health checks, by the id that the server gives them. */
/* What gives a dashboard that starves a share again: also in docs/FLEET.md.
   The kernel's switch puts the weight back to 100, as much as dnsdist has. */
const SHARE_NOW = 'systemctl set-property --runtime smartdns-dashboard.service CPUWeight=20';
const SHARE_NOW_2204 = 'cd /sys/fs/cgroup/system.slice/smartdns-dashboard.service &amp;&amp; echo 0 &gt; cpu.idle &amp;&amp; echo 20 &gt; cpu.weight';
const CHECKS = {
  services: { name: () => t('hc.services'), help: () => t('hc.services?') },
  dns: { name: () => t('hc.dns'), help: () => t('hc.dns?') },
  psn: { name: () => t('hc.psn'), help: () => t('hc.psn?') },
  relay: { name: () => t('hc.relay'), help: () => t('hc.relay?') },
  timers: { name: () => t('hc.timers'), help: () => t('hc.timers?') },
  unbound: { name: () => t('hc.unbound'), help: () => t('hc.unbound?') },
  unbound_stats: { name: () => t('hc.unboundStats'), help: () => t('hc.unboundStats?') },
  exit: { name: () => t('hc.exit'), help: () => t('hc.exit?') },
  sniproxy: { name: () => t('hc.sniproxy'), help: () => t('hc.sniproxy?') },
  server: { name: () => t('hc.server'), help: () => t('hc.server?') },
  dashboard: { name: () => t('hc.dashboard'), help: () => t('hc.dashboard?', {
    w: `<code class="cmd" dir="ltr">${SHARE_NOW}</code>`, u: `<code class="cmd" dir="ltr">${SHARE_NOW_2204}</code>` }) },
  kernel: { name: () => t('hc.kernel'), help: () => t('hc.kernel?') },
  logs: { name: () => t('hc.logs'), help: () => t('hc.logs?') },
  activity: { name: () => t('hc.activity'), help: () => t('hc.activity?'), more: 'logs' },
  ping: { name: () => t('hc.ping'), help: () => t('hc.ping?') },
  warnings: { name: () => t('hc.warnings'), help: () => t('hc.warnings?') },
  references: { name: () => t('hc.references'), help: () => t('hc.references?') },
  names: { name: () => t('nm.title'), help: () => t('hc.names?') },
  telegram: { name: () => t('tg.title'), help: () => t('hc.telegram?') },
  games: { name: () => t('hc.games'), help: () => t('hc.games?') },
};

/* ================= live feed ================= */
const feedRows = [];
const FEED_MAX = 800;
let FEED_READ = false;      // the rows of before this page have been read
let FEED_ERROR = null;      // or why not
let SERVER_STARTED = null;

/** A stream has opened: the first one, or one after a gap. Fetch the rows that
 *  no stream has carried. */
/** The server runs another version than this page's scripts: they may not
 *  fit its answers any more. Said, not done: something may be half typed. */
let NEW_SAID = false;
function newVersion(v) {
  if (!v || !PAGE_VERSION || v === PAGE_VERSION || NEW_SAID) return;
  NEW_SAID = true;
  const box = $('newBanner');
  box.className = 'banner note';
  box.innerHTML = `<strong>${t('app.newVersion')}</strong>
    <span class="banner-buttons"><button id="newReload" class="primary">${t('app.reload')}</button></span>`;
  $('newReload').addEventListener('click', () => location.reload());
}

async function onHello(h) {
  const before = SERVER_STARTED;
  SERVER_STARTED = h.started;
  /* A restarted server numbers its rows from 1 again. */
  if (before !== h.started) feedRows.length = 0;
  const last = feedRows.length ? feedRows[feedRows.length - 1].seq : 0;
  /* It has forgotten which client this page watches, too; and so has one that
     has not heard from this page for half a minute (a phone asleep). */
  const away = LINK_LOST && Date.now() - LINK_LOST > 20000;
  LINK_LOST = 0;
  if (before !== null && (before !== h.started || away) && WATCHED) dbgLoad(WATCHED, WATCH_FROM);
  if (last >= h.seq && before !== null) return;
  const limit = before === null ? 200 : FEED_MAX;
  let d;
  try {
    d = await api(`/api/feed?limit=${limit}&since_seq=${last}`);
  } catch (e) {
    FEED_ERROR = e.message;
    if (!feedRows.length) { redrawFeed(); announce('feed', []); }
    return;
  }
  FEED_READ = true;
  FEED_ERROR = null;
  const have = new Set(feedRows.map((r) => r.seq));
  feedRows.push(...d.rows.filter((r) => !have.has(r.seq)));
  feedRows.sort((a, b) => a.seq - b.seq);
  feedRows.splice(0, feedRows.length - FEED_MAX);
  if (!$('fPause').checked) redrawFeed();
  announce('feed', []);
}

/* ---- the rows of the other server, with "Both" ----
 * This server's come by themselves the moment they are there; the other one is
 * asked every few seconds, while a list of them is in view. */
let THERE = [];
let THERE_FROM = 0;         // the list was emptied then
let THERE_AT = 0;           // up to then its rows are here; 0: they are not
const THERE_MS = 4000;
const rowKey = (r) => (r.here === false ? `b${r.seq} ${r.ts}` : String(r.seq));
/** The rows of both, the oldest first. */
const feedAll = () => (bothOn() && THERE.length ? feedRows.concat(THERE).sort((a, b) => a.ts - b.ts).slice(-FEED_MAX) : feedRows);
/** Its times are by the clock of this server now; its words for them are not. */
const fromThere = (r) => { const [date, time] = fullTime(r.ts).split(' '); return { ...r, date: r.date ? date : '', time: r.date ? time : `${date} ${time}` }; };
async function loadThere() {
  if (!bothOn() || !['feed', 'overview'].includes(TAB)) return;
  const live = TAB === 'feed', c = live ? $('fClient').value.trim() : '', current = asking('there');
  const q = { limit: live ? 400 : 20, client_ip: looksLikeIp(c) ? c : '', sni: live ? $('fSni').value.trim() : '', problems_only: live && $('fProblems').checked };
  const at = whoNow() - 2;             // an answer may be that old
  let got;
  try { got = await bothRead(`feed-${TAB}`, 'feed', q, { tab: TAB, word: () => t(live ? 'tab.feed' : 'ov.latest'), poll: true }); } catch (e) { THERE_AT = 0; return; }
  if (!current() || !got) return;
  THERE_AT = got.both.state === 'both' ? at : 0;
  const have = new Set(THERE.map(rowKey));
  const more = got.rows.filter((r) => r.here === false && r.ts > THERE_FROM && !have.has(rowKey(r))).map(fromThere);
  if (!more.length && live) return;
  THERE = THERE.concat(more).sort((a, b) => a.ts - b.ts).slice(-FEED_MAX);
  if (live && !$('fPause').checked) redrawFeed();
  announce('feed', []);
}
const thereNow = poll(THERE_MS, ['feed'], loadThere);
poll(5000, ['overview'], loadThere);
document.addEventListener('sd:tab', loadThere);
document.addEventListener('sd:both', (e) => {
  if (e.detail === 'choice') { THERE = []; THERE_AT = 0; redrawFeed(); announce('feed', []); }
  loadThere();
});

/** Why there is no row to show: not read yet, not readable, or none. */
function feedNone(cols, lines) {
  if (!FEED_READ && !feedRows.length) {
    const why = FEED_ERROR || (LINK_LOST ? t('ov.unreachable') : '');
    return emptyRow(cols, why, why ? 'error' : 'loading', lines);
  }
  if (bothOn()) cols++;
  if (cols >= 8 && FEED_USER && !FEED_USER.got.user) return emptyRow(cols, t('feed.noUser'));
  return emptyRow(cols, feedAll().length ? t('feed.noneMatch') : t('feed.empty'));
}

/** Whose rows the filter wants: that one's addresses, each in its own time.
 *  Read anew after every fetch of the names: the user may have another one. */
let FEED_USER = null;       // { text, got }, what is typed and what was found
async function feedUser() {
  const text = whoFirst() ? userOf($('fClient').value) : '';
  const current = asking('feed-user');
  if (!text) { FEED_USER = null; return; }
  const put = (got) => {
    if (!got || !current()) return;
    FEED_USER = { text, got };
    redrawFeed();
  };
  put(await findUser(text, 14, put).catch(() => null));
}

function feedMatches(r) {
  const c = $('fClient').value.trim();
  const s = $('fSni').value.trim().toLowerCase(), user = whoFirst() ? userOf(c) : '';
  if (user) {
    if (!FEED_USER || FEED_USER.text !== user || !hadIt(FEED_USER.got, r.client_ip, beganAt(r))) return false;
  } else if (c && r.client_ip !== c) return false;
  if (s && !(r.sni || '').includes(s)) return false;
  if ($('fProblems').checked && !r.problem) return false;
  return true;
}

/** A name of a list; a connection without one is not called "(null)". */
const nameCell = (name) => (isNoName(name) ? `<span class="meta phrase" title="${esc(t('ov.noNameHelp'))}">${esc(t('ov.noName'))}</span>` : esc(name));
function sniCell(r) {
  if (r.unused) return `<span class="phrase meta" title="${esc(t('feed.unusedWhy'))}">${esc(t('feed.unused'))}</span>`;
  return !isNoName(r.sni) ? esc(r.sni) : `<span class="tag bad">${t('feed.noSni')}</span>`;
}
function originCell(r, withPort) {
  if (r.unused) return '-';
  if (r.origin_failed) return '<span class="tag bad">NONE</span>';
  return esc(withPort ? r.origin_ip + ':' + (r.origin_port || '') : r.origin_ip);
}

/* ================= an address, wherever it appears ================= */
/** A client address the operator can follow: its Logs profile, a complaint
    check around now, the live watch. The read-only account gets the text.
    With the user it had from `from` to `to`, or that one in its place
    (names.js). */
function ipCell(ip, from, to) {
  if (whoFirst() && from !== undefined) return whoCell(ip, from, to);
  const user = from === undefined ? '' : who(ip, from, to);
  if (!SEES_LOGS || !ip) return (user ? `<bdi dir="ltr">${esc(ip)}</bdi>` : esc(ip)) + user;
  return `<button class="link mono ipm" data-ipm="${esc(ip)}" aria-haspopup="menu">${esc(ip)}</button>${user}`;
}
/** A connection is in the log when it ends; whose it was is a question of
 *  when it began. */
const beganAt = (r) => Math.floor(r.ts - (r.duration || 0));

/** Where in Logs a thing is: an address's or a name's profile, or what the
    search box understands. The read-only account has no Logs. */
function logsHref(kind, value) {
  return '#logs/' + kind + '/' + encodeURIComponent(value) + (kind === 'q' ? '' : '?r=7d');
}
function logsLink(kind, value, label) {
  if (!SEES_LOGS || !value) return '';
  return ` <a class="link lg-xlink" href="${esc(logsHref(kind, value))}">${esc(label || whoWord('ipProfile'))}</a>`;
}
if ($('dbgLogs')) {
  $('dbgLogs').addEventListener('click', () => {
    const ip = ($('dbgClient').value || '').trim(), user = whoFirst() && userOf(ip);
    if (ip) location.hash = logsHref(user ? 'user' : 'ip', user || ip).slice(1);
  });
}

/* What the Logs place asks of the other places: the normal, guarded flows. */
document.addEventListener('sd:logs-go', (e) => {
  const d = e.detail || {};
  if (d.watch) { showTab('debug'); $('dbgClient').value = d.watch; dbgAsk(d.watch); }
  if (d.probe) { showTab('allow'); $('addDomain').value = d.probe; $('probeBtn').click(); }
  if (d.lookup) { showTab('lookup'); $('lkName').value = d.lookup; $('lkGo').click(); }
  if (d.add) { showTab('allow'); $('addDomain').value = d.add; $('addDomain').focus(); }
});

/** The seconds a connection took, in a column of them. */
const seconds = (v) => num(v, { minimumFractionDigits: 2, maximumFractionDigits: 2 });

/** The first `n` rows of a table have just come: they slide in. A whole
 *  batch at once does not: that is a list, not news. */
function news(body, n) {
  if (n <= NEWS_MAX) [...body.rows].slice(0, n).forEach((tr) => once(tr, 'fresh', 1500));
}

function feedRowHtml(r) {
  return `<tr class="${r.problem ? 'problem' : ''}">
    ${rowTimeCell(r)}${srvCell(r)}<td>${esc(r.source)}</td>
    <td>${ipCell(r.client_ip, beganAt(r))}</td><td class="name">${inGroup(sniCell(r), r.group)}</td>
    <td>${originCell(r, true)}</td>
    <td class="num">${bytes(r.from_origin)}</td>
    <td class="num">${bytes(r.to_origin)}</td>
    <td class="num">${seconds(r.duration)}</td></tr>`;
}

function onFeed(batch) {
  batch.forEach((r) => feedRows.push(r));
  while (feedRows.length > FEED_MAX) feedRows.shift();
  announce('feed', batch);
  beat($('sseDot'));

  if (!$('fPause').checked) {
    const body = $('feedBody');
    const shown = batch.filter(feedMatches);
    if (shown.length) {
      if (body.querySelector('.state-cell')) body.innerHTML = '';
      body.insertAdjacentHTML('afterbegin',
        shown.reverse().map(feedRowHtml).join(''));      // the newest on top
      news(body, shown.length);
      while (body.rows.length > FEED_MAX) body.deleteRow(body.rows.length - 1);
    }
    $('fMeta').textContent = t('feed.buffered', { n: feedAll().length });
  }

  /* The client that the server watches, not what is typed in the field. Kept
     for a change of language, and as long as the feed. */
  const mine = WATCHED ? batch.filter((r) => r.client_ip === WATCHED && isTheirs(r)).reverse() : [];
  if (mine.length) {
    LAST_CLIENT_ROWS = mine.concat(LAST_CLIENT_ROWS || []).slice(0, DBG_MAX);
    const tb = $('dbgProxied');
    if (tb.querySelector('.state-cell')) tb.innerHTML = '';
    tb.insertAdjacentHTML('afterbegin', mine.map(dbgProxiedRow).join(''));
    news(tb, mine.length);
    while (tb.rows.length > DBG_MAX) tb.deleteRow(tb.rows.length - 1);
  }
}

function redrawFeed() {
  const all = feedAll(), rows = all.filter(feedMatches).slice().reverse();
  $('feedBody').innerHTML = rows.length
    ? rows.map(feedRowHtml).join('')
    : feedNone(8);
  $('fMeta').textContent = t('feed.shown', { s: rows.length, n: all.length });
}

['fClient', 'fSni'].forEach((id) => $(id).addEventListener('input', redrawFeed));
$('fClient').addEventListener('input', () => {
  FEED_USER = null;
  const text = $('fClient').value;
  setTimeout(() => { if ($('fClient').value === text && !FEED_USER) feedUser(); }, whoFirst() ? 250 : 0);
});
suggest($('fClient'), () => { redrawFeed(); feedUser(); });
document.addEventListener('sd:names', feedUser);
$('fProblems').addEventListener('change', () => { redrawFeed(); thereNow(); });
/* What came in while it was paused. */
$('fPause').addEventListener('change', () => { if (!$('fPause').checked) redrawFeed(); });
$('fClear').addEventListener('click', () => {
  feedRows.length = 0;
  THERE = [];
  THERE_FROM = whoNow();
  redrawFeed();
});

/* ================= debug client ================= */
let LAST_GREPQ = null;
let LAST_CLIENT_ROWS = null;
let CLIENT_BUSY = false;    // its rows are being read
let CLIENT_ERROR = null;    // or could not be
let WATCHED = '';
let WATCH_FROM = 0;         // for a user: since when the address is theirs
const isTheirs = (r) => !WATCH_FROM || beganAt(r) >= WATCH_FROM;
const DBG_MAX = 300;        // rows in the proxied table, as many as it loads

function dbgProxiedRow(r) {
  return `<tr class="${r.problem ? 'problem' : ''}">${rowTimeCell(r)}${srvCell(r)}<td class="name">${sniCell(r)}</td>
    <td>${originCell(r, false)}</td><td class="num">${bytes(r.from_origin)}</td>
    <td class="num">${bytes(r.to_origin)}</td>
    <td class="num">${seconds(r.duration)}</td></tr>`;
}

function onUnproxied(d) {
  /* The client the server watches, not what is being typed in the field. Of
     both it is asked for (dbgBoth). */
  if (!d || !WATCHED || d.client_ip !== WATCHED || bothOn()) return;
  LAST_GREPQ = d;
  renderUnproxied(d);
}

function renderUnproxied(d) {
  if (!d) return;
  const tb = $('dbgUnproxied');
  const cols = 5 + bothOn();
  if (d.error) {
    patch(tb, emptyRow(cols, t('dbg.grepqFailed') + ': ' + msg(d.error), 'error'));
    return;
  }
  const rows = (d.unproxied || []).filter((e) => !WATCH_FROM || e.client_seen >= WATCH_FROM);
  if (!rows.length) {
    patch(tb, emptyRow(cols, t('dbg.noUnproxied')));
  } else {
    const html = rows.map((e) => {
      const listed = e.matched_suffix
        ? `<span class="tag warn" title="${esc(t('dbg.listedTitle'))}">${t('dbg.listedTag')}</span>`
        : '';
      const seen = e.seen_in_proxy_log
        ? `<span class="tag ok" title="${esc(t('dbg.alsoProxiedT'))}">${t('dbg.alsoProxied')}</span>`
        : '';
      return `<tr data-row-id="${esc(`${e.server || ''} ${e.name}`)}">
        ${timeTd(fullTime(e.first_seen), e.client_seen ? { ip: d.client_ip, at: e.client_seen } : null)}${srvCell(e)}
        <td class="name">${esc(e.name)}${listed}${seen}</td>
        <td class="num">${num(e.count)}</td>
        <td>${esc((e.qtypes || []).join(','))}</td>
        <td><button class="ghost" ${WRITES} data-add="${esc(e.name)}">${t('dbg.addBtn')}</button></td>
      </tr>`;
    }).join('');
    patch(tb, html);
    tb.querySelectorAll('button[data-add]').forEach((b) => {
      b.onclick = () => {
        showTab('allow');
        $('addDomain').value = b.dataset.add;
        /* It is written to a file: the address, also while users are shown. */
        const typed = $('dbgClient').value.trim();
        $('addNote').value = t('dbg.noteFor') + ' ' + (looksLikeIp(typed) ? typed : WATCHED);
        $('addDomain').focus();
      };
    });
  }
  $('dbgMeta').textContent = t('dbg.summary', {
    u: (d.unproxied || []).length,
    p: (d.proxied || []).length,
    r: d.rows,
  }) + ' · ' + ago(d.ts) + (d.part_error ? ` · ${msg(d.part_error)}` : '');
}

function renderClientRows(rows) {
  LAST_CLIENT_ROWS = rows;
  const cols = 6 + bothOn();
  $('dbgProxied').innerHTML = rows && rows.length ? rows.map(dbgProxiedRow).join('')
    : rows ? emptyRow(cols, t('dbg.noProxied'))
      : CLIENT_BUSY ? emptyRow(cols, t('dbg.loading'), 'loading')
        : CLIENT_ERROR ? emptyRow(cols, CLIENT_ERROR, 'error')
          : whoFirst() ? emptyNext(cols, t('dbg.pickUser'), t('next.typeUser'), 'dbgClient')
            : emptyNext(cols, t('dbg.pick'), t('next.type'), 'dbgClient');
}

/** Who had the address while these rows came in, or, of a user, which
 *  addresses that one had. */
let DBG_USER = null;
const spansMore = (d) => (d.spans.length > 20 || d.spans_more ? `<span class="meta">${t('nm.spansMore')}</span>` : '');
function drawDbgWho() {
  const u = DBG_USER, box = $('dbgWho');
  if (!NAMES) { box.innerHTML = ''; return; }
  if (!u) { box.innerHTML = WATCHED ? whoList(WATCHED, -86400, NOW) : ''; return; }
  if (!u.user) { box.innerHTML = userPicks(u, 'data-dbg-user'); return; }
  const line = (s) => `<span class="who-line">${s.end === null
    ? `<button type="button" class="link mono" data-dbg-ip="${esc(s.ip)}">${esc(s.ip)}</button>` : ipCell(s.ip)} <span class="who-at">${esc(whoAlways(s))}</span>${s.end === null ? whoDoubt(s.ip) : ''}</span>`;
  box.innerHTML = `<div class="who-all"><span class="meta">${t('dbg.userHad', { u: whoName(u.user) })}</span>${u.spans.slice(0, 20).map(line).join('')
    }${spansMore(u)}${u.spans.length ? '' : `<span class="meta">${t('dbg.userNone')}</span>`}${!SEES_LOGS ? ''
    : ` <a class="link" href="${esc(logsHref('user', u.user))}">${whoWord('ipUser')}</a>`}</div>`
    + (u.spans.length && !u.spans.some((s) => s.end === null) ? alertBox('info', t('dbg.userOff')) : '');
}
/** The server keeps the watch over a reload of the page, but knows only the
 *  address: for this tab, whose it was, to go on following that one. */
function watchedUser(user) {
  try {
    if (user === undefined) return sessionStorage.getItem('sd_watched') || '';
    if (user) sessionStorage.setItem('sd_watched', user); else sessionStorage.removeItem('sd_watched');
  } catch (e) { /* the address is watched all the same */ }
  return '';
}
/** Typed: an address, or, where names are set up, a user. */
async function dbgAsk(text) {
  const user = userOf(text);
  if (!user) { DBG_USER = null; await dbgLoad(text); return; }
  const current = asking('client');
  try {
    /* One that only the other server knows is found with its answer. */
    const got = await findUser(user, 14, (more) => { if (more.user && DBG_USER && !DBG_USER.user && DBG_USER.wanted === user) dbgAsk(user); });
    if (!current()) return;
    got.wanted = user;
    /* The same one, at another address than before: what that one did at the
       last one stays, up to the second in which it was somebody else's. */
    const kept = whoFirst() && DBG_USER && DBG_USER.user && DBG_USER.user === got.user
      ? (LAST_CLIENT_ROWS || []).filter((r) => hadIt(got, r.client_ip, beganAt(r))) : [];
    DBG_USER = got;
    const now = got.spans.find((s) => s.end === null);
    if (whoFirst() && got.user) { $('dbgClient').value = got.user; watchedUser(got.user); }
    if (now) {
      if (!whoFirst()) $('dbgClient').value = now.ip;
      await dbgLoad(now.ip, now.start, kept);
    } else await unwatch(kept);
  } catch (e) { if (current()) $('dbgWho').innerHTML = alertBox('error', esc(e.message)); }
}
/* The address of a watched user may go to somebody else: what comes in then is
   not that user's. Looked at after every fetch of the names. */
document.addEventListener('sd:names', async () => {
  if (NAMES && NAMES.loading) return;           // nothing is said until they are all there
  const u = DBG_USER, has = (got) => got.spans.some((s) => s.end === null);
  /* One who is followed and has no address may have the next one by now. */
  const waits = whoFirst() && u && u.user && !WATCHED && !has(u);
  if (!NAMES || !u || !u.user || !(WATCHED || waits)) { drawDbgWho(); return; }
  const got = await findUser(u.user, 14).catch(() => null);
  if (!got || DBG_USER !== u) return;
  if (waits ? has(got) : !got.spans.some((s) => s.ip === WATCHED && s.start === WATCH_FROM && s.end === null)) { dbgAsk(u.user); return; }
  DBG_USER = got;
  drawDbgWho();
});
document.addEventListener('sd:redraw', drawDbgWho);
$('dbgWho').addEventListener('click', (e) => {
  const u = e.target.closest('[data-dbg-user]'), ip = e.target.closest('[data-dbg-ip]');
  if (u) { $('dbgClient').value = u.dataset.dbgUser; dbgAsk(u.dataset.dbgUser); }
  if (ip && DBG_USER) {
    const s = DBG_USER.spans.find((x) => x.ip === ip.dataset.dbgIp && x.end === null);
    if (!whoFirst()) $('dbgClient').value = s.ip;
    dbgLoad(s.ip, s.start);
  }
});

/** `from`: not what the address did before then. `kept`: rows of the same user
 *  at an address of before. */
async function dbgLoad(ip, from = 0, kept = []) {
  if (!ip) return;
  if (!from) { DBG_USER = null; watchedUser(''); }
  WATCH_FROM = from;
  const current = asking('client');
  /* Until the server watches this one, no rows of the last one come in. */
  WATCHED = '';
  LAST_GREPQ = null;
  CLIENT_BUSY = true;
  CLIENT_ERROR = null;
  renderClientRows(null);
  $('dbgUnproxied').innerHTML = emptyRow(5 + bothOn(), t('dbg.loading'), 'loading');
  try {
    await api('/api/watch', { method: 'POST', body: { client_ip: ip } });
    if (!current()) return;
    WATCHED = ip;
    drawDbgWho();
    const d = await api('/api/client/' + encodeURIComponent(ip));
    if (!current()) return;
    CLIENT_BUSY = false;
    renderClientRows((d.proxy_rows || []).filter(isTheirs).reverse()
      .concat(kept.filter((r) => r.client_ip !== ip)).slice(0, DBG_MAX));
    LAST_GREPQ = d.grepq;
    renderUnproxied(d.grepq);
    dbgBoth();

    const hint = $('dbgPermitHint');
    if (!(d.proxy_rows || []).length && (d.grepq.unproxied || []).length) {
      hint.className = 'alert info';
      hint.dataset.msgEn = d.permitted_hint.en;
      hint.dataset.msgFa = d.permitted_hint.fa;
      hint.textContent = msg(d.permitted_hint);
    } else {
      hint.className = 'alert info hidden';
    }
  } catch (e) {
    if (!current()) return;
    CLIENT_BUSY = false;
    CLIENT_ERROR = e.message;
    if (!LAST_CLIENT_ROWS) renderClientRows(null);
    $('dbgUnproxied').innerHTML = emptyRow(5 + bothOn(), e.message, 'error');
  }
}

/** With "Both": what the other server has of the same address, and every few
 *  seconds again. The rows of this one come in by themselves. */
async function dbgBoth() {
  const ip = WATCHED, current = asking('client-both');
  if (!bothOn() || !ip) return;
  const put = (d) => {
    if (!current() || WATCHED !== ip || !LAST_CLIENT_ROWS) return;
    const there = d.proxy_rows.filter((r) => r.here === false).map(fromThere).filter(isTheirs);
    const rows = LAST_CLIENT_ROWS.filter((r) => r.here !== false || r.client_ip !== ip).concat(there);
    renderClientRows(rows.sort((a, b) => b.ts - a.ts).slice(0, DBG_MAX));
    LAST_GREPQ = d.grepq;
    renderUnproxied(d.grepq);
  };
  try { put(await bothRead('client', 'client', { client_ip: ip, limit: DBG_MAX }, { tab: 'debug', poll: true, soon: put })); } catch (e) { /* this server's rows are there */ }
}
poll(10000, ['debug'], dbgBoth);
document.addEventListener('sd:both', (e) => {
  if (e.detail !== 'choice') { dbgBoth(); return; }
  if (WATCHED) dbgLoad(WATCHED, WATCH_FROM); else renderClientRows(null);
});

$('dbgGo').addEventListener('click', () => dbgAsk($('dbgClient').value.trim()));
$('dbgClient').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') dbgAsk($('dbgClient').value.trim());
});
suggest($('dbgClient'), dbgAsk);
$('dbgStop').addEventListener('click', () => {
  $('dbgClient').value = '';
  DBG_USER = null;
  watchedUser('');
  unwatch();
});
/** No address is watched any more. After the rows of a user's address: those
 *  go, too, since what is said above them is of now. */
async function unwatch(kept = []) {
  asking('client');
  const ofUser = WATCH_FROM;
  WATCHED = '';
  WATCH_FROM = 0;
  drawDbgWho();
  if (CLIENT_BUSY || ofUser || DBG_USER) {      // nobody waits for those rows now
    CLIENT_BUSY = false;
    renderClientRows(kept.length ? kept : null);
    $('dbgUnproxied').innerHTML = '';
  }
  try {
    await api('/api/watch', { method: 'POST', body: { client_ip: '' } });
    $('dbgMeta').textContent = t('dbg.notWatching');
  } catch (e) {
    $('dbgMeta').textContent = e.message;
  }
}
$('dbgKnown').addEventListener('change', (e) => {
  if (!e.target.value) return;
  const g = whoFirst() && whoKnown(`${e.target.value} ${NOW} ${NOW}`), user = g && g.sure ? g.had[0].user : '';
  $('dbgClient').value = user || e.target.value;
  if (user) dbgAsk(user); else dbgLoad(e.target.value);
});

async function loadClients() {
  try {
    const d = await (bothOn() ? bothRead('clients', 'clients', {}, { tab: 'debug', word: () => t('dbg.recent'), poll: true }) : api('/api/clients'));
    const sel = $('dbgKnown');
    const cur = sel.value;
    sel.innerHTML = `<option value="">${esc(recentWord())}</option>` +
      d.clients.map((c) =>
        whoOption(c.client_ip, `${c.client_ip} — ${t(c.problems ? 'dbg.recentBad' : 'dbg.recentN', { n: num(c.count), p: num(c.problems) })}`)
      ).join('');
    sel.value = cur;
    whoLook();
  } catch (e) { /* transient */ }
}

/* ================= allow-list ================= */
let ALLOW = null;           // GET /api/domains; drawn in domains.js
let ALLOW_ERROR = null;     // why the last reading of it failed

async function loadAllow() {
  const current = asking('allow');
  ALLOW_ERROR = null;
  if (!ALLOW) renderAllow();
  let d;
  try {
    d = await api('/api/domains');
  } catch (e) {
    if (!current()) return;
    ALLOW_ERROR = e.message;
    renderAllowIssues(ALLOW);
    renderAllow();
    return;
  }
  if (!current()) return;
  ALLOW = d;
  loadHints();                  // the suggestions are about this list, too
  READ.allow = { ts: Date.now() / 1000, key: '', error: '' };
  keepFocus($('tab-allow'), () => { renderAllowIssues(d); renderAllow(); drawGroupChoice(); });
  drawRead('allow');
}

function renderAllowIssues(d) {
  if (!d) return;
  $('allowCount').textContent = d.error ? '' : `(${num(d.entries.length)})`;
  const issues = [];
  /* Without any list the reason stands in the list (renderAllow). */
  if (ALLOW_ERROR) issues.push(`<div class="alert error">${esc(ALLOW_ERROR)}</div>`);
  if (d.duplicates.length) {
    issues.push(`<div class="alert warn">${t('allow.dupes', { n: d.duplicates.length })}
      <button class="ghost" ${WRITES} id="dedupe">${t('allow.dedupe')}</button><br><bdi>` +
      esc(d.duplicates.map((x) => `${x[0]}:${x[1]}`).join(', ')) + '</bdi></div>');
  }
  if (d.invalid.length) {
    issues.push(`<div class="alert warn">${t('allow.invalid', { n: d.invalid.length })}: ` +
      esc(d.invalid.map((x) => x[0]).join(', ')) + '</div>');
  }
  if (d.redundant.length) {
    issues.push(`<div class="alert info">${t('allow.redundant', { n: d.redundant.length })}
      <button class="ghost" id="redOpen" aria-expanded="${RED_OPEN}">${t('allow.redReview')}</button></div>
      <div id="redBox" class="${RED_OPEN ? '' : 'hidden'}">${redundantHtml(d.redundant)}</div>`);
  }
  $('allowIssues').innerHTML = issues.join('');
  redundantState();
  if ($('dedupe')) {
    $('dedupe').addEventListener('click', async () => {
      await preview('dedupe', '', '');
      $('planBox').scrollIntoView({ block: 'nearest' });
    });
  }
}

/** Entries that a broader one covers. Nothing is chosen for the operator, and
 *  what they choose goes through the preview like every other change. */
let RED_OPEN = false;
const RED_CHOSEN = new Set();
function redundantHtml(pairs) {
  const have = new Set(pairs.map((x) => x[0]));
  RED_CHOSEN.forEach((n) => { if (!have.has(n)) RED_CHOSEN.delete(n); });
  return `<p class="hint">${t('allow.redHint')}</p>
    <div class="scroll short"><table class="t"><thead><tr>
      <th><input type="checkbox" id="redAll" ${WRITES} aria-label="${esc(t('allow.redAll'))}" ${RED_CHOSEN.size === pairs.length ? 'checked' : ''}></th>
      <th>${t('col.suffix')}</th><th>${t('allow.redCover')}</th></tr></thead><tbody>
    ${pairs.map(([name, cover]) => `<tr><td><input type="checkbox" data-red="${esc(name)}" ${WRITES}
        aria-label="${esc(name)}" ${RED_CHOSEN.has(name) ? 'checked' : ''}></td>
      <td class="name">${esc(name)}</td><td class="name">${esc(cover)}</td></tr>`).join('')}
    </tbody></table></div>
    <div class="btn-line"><button id="redGo" ${WRITES}></button></div>`;
}
function redundantState() {
  if (!$('redGo')) return;
  $('redGo').textContent = t('allow.redGo', { n: num(RED_CHOSEN.size) });
  $('redGo').disabled = READONLY || !RED_CHOSEN.size;
}
$('allowIssues').addEventListener('click', async (e) => {
  if (e.target.id === 'redOpen') {
    RED_OPEN = !RED_OPEN;
    $('redBox').classList.toggle('hidden', !RED_OPEN);
    e.target.setAttribute('aria-expanded', String(RED_OPEN));
  }
  if (e.target.id === 'redGo') {
    await preview('redundant', '', '', { names: [...RED_CHOSEN] });
    $('planBox').scrollIntoView({ block: 'nearest' });
  }
});
$('allowIssues').addEventListener('change', (e) => {
  const boxes = [...$('allowIssues').querySelectorAll('[data-red]')];
  if (e.target.id === 'redAll') boxes.forEach((b) => { b.checked = e.target.checked; });
  boxes.forEach((b) => (b.checked ? RED_CHOSEN.add(b.dataset.red) : RED_CHOSEN.delete(b.dataset.red)));
  if ($('redAll')) $('redAll').checked = boxes.length > 0 && boxes.every((b) => b.checked);
  redundantState();
});

let LAST_PLAN = null;

async function preview(action, domain, note, more) {
  const box = $('planBox');
  if (LAST_PLAN && LAST_PLAN.busy) return;      // it is being applied: its result comes here
  const current = asking('plan');
  LAST_PLAN = null;             // another language must not bring it back under the new name
  box.innerHTML = stateHtml('loading', t('allow.building'));
  let p;
  try {
    p = await api('/api/domains/preview', {
      method: 'POST',
      body: { action, domain, comment: note !== undefined ? note : $('addNote').value, ...more },
    });
  } catch (e) {
    if (current()) box.innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
    return;
  }
  if (!current()) return;
  LAST_PLAN = p;
  renderPlan(p);
}

/** What applying does. The server says whether the active names stay the same:
 *  then it only writes. With no service to restart ([services] restart is
 *  empty), without the sentence about restarting. */
function applyWarn(p) {
  /* What it runs and restarts is said by the server, over this. */
  if (p.action === 'activate') return `<div class="alert info">${t('act.does', { b: esc(p.backup_dir) })}</div>`;
  if (p.names_same) return `<div class="alert info">${t('allow.applyWarnSame', { b: esc(p.backup_dir) })}</div>`;
  const units = (p.restart_units || []).join(' ');
  return `<div class="alert warn">${t(units ? 'allow.applyWarn' : 'allow.applyWarnNo', {
    b: esc(p.backup_dir), s: esc(p.update_script), u: esc(units) })}</div>`;
}

function renderPlan(p, again) {
  if (!p) return;
  const box = $('planBox');
  const parts = [];
  if (p.blockers.length) {
    parts.push(`<div class="alert error"><strong>${t('allow.refused')}</strong><ul>` +
      p.blockers.map((b) => `<li>${esc(msg(b))}</li>`).join('') + '</ul></div>');
  }
  p.warnings.forEach((w) => {
    parts.push(`<div class="alert warn">${esc(msg(w))}</div>`);
  });
  if (p.notes.length) {
    parts.push('<div class="alert info"><ul>' +
      p.notes.map((n) => `<li>${esc(msg(n))}</li>`).join('') + '</ul></div>');
  }
  if (p.observed_subdomains && p.observed_subdomains.length) {
    parts.push('<details><summary>' +
      esc(t('allow.observedUnder', { t: p.target, n: p.observed_subdomains.length })) +
      '</summary><pre class="diff">' + esc(p.observed_subdomains.join('\n')) +
      '</pre></details>');
  }
  if (p.diff) parts.push(`<pre class="diff">${diffHtml(p.diff)}</pre>`);

  if (p.ok) {
    parts.push(applyWarn(p));
    if (p.peer_reminder) {
      parts.push(`<div class="alert info">${esc(msg(p.peer_reminder))}</div>`);
    }
    parts.push(`<div class="confirm-row">
      <label for="applyConfirm" class="lbl">${t('allow.typeToConfirm', { t: esc(p.target) })}</label>
      <input id="applyConfirm" size="28" autocomplete="off" dir="ltr">
      <button id="applyGo" class="danger" ${p.busy ? 'disabled' : ''}>${p.action === 'activate' ? t('act.go') : (p.restart_units || []).length && !p.names_same ? t('allow.applyBtn') : t('allow.applyBtnNo')}</button>
      ${p.both ? `<button id="applyBoth" class="danger" disabled
          title="${esc(t('mirror.hint'))}">${t('mirror.both')}</button>` : ''}
    </div>
    ${p.both ? `<p class="hint">${t('mirror.hint')}</p><p id="bothWhy" class="hint">${t('mirror.asking')}</p>` : ''}
    <div id="applyOut">${p.busy ? `<div class="alert info">${t('allow.applying')}</div>` : ''}</div>`);
  }
  keepTyped(box, () => { box.innerHTML = parts.join(''); });

  if (p.ok) {
    $('applyGo').addEventListener('click', () => applyPlan(p));
    if ($('applyBoth')) {
      $('applyBoth').addEventListener('click', () => applyPlan(p, true));
      peerReady(p);
    }
    $('applyConfirm').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') applyPlan(p);
    });
    if (!again) $('applyConfirm').focus();
  }
}

/** Both servers only if the other one is there and new enough. */
async function peerReady(p) {
  const r = await api('/api/peer/ready').catch((e) => ({ ok: false, reason: e.message }));
  if (LAST_PLAN !== p || !$('bothWhy')) return;
  $('applyBoth').disabled = !r.ok || !!p.busy;
  const old = r.ok && p.names_same && r.restarts_always;
  $('bothWhy').className = r.ok && !old ? 'hidden' : 'alert warn';
  $('bothWhy').textContent = old ? t('mirror.restartsThere', { v: r.version || '?' })
    : r.ok ? '' : t('mirror.notNow', { w: msg(r.reason) });
}

/** What came of a guarded change; if it worked, with the tick. */
function outcomeHtml(ok, html, kind = 'error') {
  return ok ? doneHtml(html) : `<div class="alert ${kind}">${html}</div>`;
}

const appliedWord = (r) => (r.plan && r.plan.action === 'activate' ? t(r.ok ? 'act.done' : 'act.failed') : !r.ok ? t('allow.failed') : r.names_same ? t('allow.appliedSame') : t('allow.applied'));

function stepList(steps) {
  return (steps || []).map((s) =>
    `<li>${s.ok ? '✓' : '✗'} ${esc(s.name)}` +
    (s.detail ? ' — <code>' + esc(String(s.detail).slice(0, 300)) + '</code>' : '') +
    '</li>').join('');
}

async function applyPlan(p, both) {
  if (p.busy) return;           // Enter twice is one apply
  p.busy = true;
  if ($('applyGo')) $('applyGo').disabled = true;
  if ($('applyBoth')) $('applyBoth').disabled = true;
  $('applyOut').innerHTML =
    `<div class="alert info">${both ? t('mirror.running') : p.action === 'activate' ? t('act.running') : t('allow.applying')}</div>`;
  try {
    let r = await api(both ? '/api/domains/apply-both' : '/api/domains/apply', {
      method: 'POST',
      body: { token: p.token, confirm: $('applyConfirm').value.trim() },
    });
    if (r.running) r = await followJob($('applyOut'), r.job);
    const out = [];
    if (r.lost) out.push(lostHtml(r));
    else if (both && r.refused) {
      out.push(`<div class="alert warn">${esc(msg(r.error))}` +
        (r.can_sync ? ` <button id="openSync" class="ghost">${t('sync.open')}</button>` : '') +
        '</div>');
    } else if (both) {
      const peer = r.peer || {};
      out.push(outcomeHtml(peer.ok, `<strong>${peer.ok ? t('mirror.peerOk') : t('mirror.peerFail')}</strong>
        ${peer.error ? esc(msg(peer.error)) : ''}
        <ul>${stepList(peer.steps)}</ul>`));
      const loc = r.local;
      if (loc) {
        out.push(outcomeHtml(loc.ok, `<strong>${appliedWord(loc)}</strong>
          ${loc.error ? esc(msg(loc.error)) : ''}
          <ul>${stepList(loc.steps)}</ul>`));
      }
      if (r.error || r.dns) out.push(`<div class="alert warn">${esc(msg(r.error || r.dns))}</div>`);
    } else {
      out.push(outcomeHtml(r.ok, `<strong>${appliedWord(r)}</strong>
        ${[r.error, ...(r.said || []), r.not_asked].filter(Boolean).map((m) => esc(msg(m))).join(' ')}
        <ul>${stepList(r.steps)}</ul>`));
    }
    $('applyOut').innerHTML = out.join('');
    if (!both) offerSync('applyOut', r);
    if ($('openSync')) $('openSync').addEventListener('click', () => openSync('push'));
    LAST_PLAN = null;
    if (r.ok && p.action === 'move') pickNone();
    if (r.ok) listChanged(p);
    loadAllow(); loadChanges(); loadLast(); loadStatus(); loadPairNote();
  } catch (e) {
    p.busy = false;
    $('applyOut').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
    wrongWord($('applyConfirm'), p.target);
    /* Both buttons are off while one works: the one for this server is back
       at once, the one for both when the other server still answers. */
    if ($('applyGo')) $('applyGo').disabled = false;
    if ($('applyBoth')) peerReady(p);
  }
}

/** After a change: what the message at the top says may be over, or have begun. */
const loadStatus = () => api('/api/status').then(renderStatus).catch(() => {});

/** "Activate again" is asked for from any place; its preview is where every
 *  change of the list has it. */
async function openActivate() {
  showTab('allow');
  await preview('activate', '', '');
  $('planBox').scrollIntoView({ block: 'nearest' });
}

let CHANGES = [];
async function loadChanges() {
  try {
    CHANGES = (await api('/api/changes')).changes;
    renderChanges();
  } catch (e) { /* ignore */ }
}
function renderChanges() {
  $('changeCard').classList.toggle('hidden', !CHANGES.length);
  $('changeBody').innerHTML = CHANGES.map((c) => `<tr>
    ${timeCell(c.ts, {})}<td class="wrap phrase" title="${esc(c.action)}">${esc(actionWord(c.action))}<br>${mono(c.target)}</td>
    <td class="wrap">${c.ok ? `<span class="tag ok">${t('chg.done')}</span>`
               : '<span class="tag bad">' + esc(msg(c.error) || '!') + '</span>'}${c.backup ? `<br><span class="meta" title="${esc(c.backup)}">${t('col.backup')} ✓</span>` : ''}</td></tr>`).join('');
}

/* The last change that was written here, and taking it back (admins). */
let LAST_CHANGE = null;
async function loadLast() {
  if (READONLY) return;
  const current = asking('last');
  const got = await api('/api/domains/last-change').catch(() => null);
  if (!current()) return;
  LAST_CHANGE = got;
  renderLast();
}
function renderLast() {
  if (READONLY) return;
  const d = LAST_CHANGE, c = d && d.change;
  $('lastCard').classList.toggle('hidden', !c);
  if (!c) return;
  const what = c.action === 'undo' && c.of ? t('un.of', { a: t('au.undo'), w: actionWord(c.of) }) : actionWord(c.action);
  const open = !!$('lastBody').querySelector('details[open]');
  keepFocus($('lastBody'), () => {
    $('lastBody').innerHTML = `<p class="un-what"><strong>${esc(what)}</strong> <bdi class="mono" dir="ltr">${esc(c.target)}</bdi></p>
      <p class="meta">${timeSpan(fullTime(c.ts))} · ${esc(t('un.by', { u: ltr(c.by || '?') }))}${c.both ? ` · ${t('un.both')}` : ''}</p>
      ${d.diff ? `<details${open ? ' open' : ''}><summary>${t('un.diff')}</summary><pre class="diff">${diffHtml(d.diff)}</pre></details>` : ''}
      ${d.can ? `<div class="btn-line"><button id="undoGo" class="ghost">${t('un.go')}</button></div>`
    : `<div class="alert info">${t('un.no')} ${esc(msg(d.why))} <button id="undoBackups" class="link">${t('un.backups')}</button></div>`}`;
  });
  if ($('undoGo')) $('undoGo').onclick = async () => {
    await preview('undo', '', '');
    $('planBox').scrollIntoView({ block: 'nearest' });
  };
  if ($('undoBackups')) $('undoBackups').onclick = () => showTab('backups');
}
document.addEventListener('sd:redraw', renderLast);

/* ================= lookup ================= */
let LAST_LOOKUP = null;
$('lkResolver').value = LOCAL_IP;
$('lkResolver').disabled = READONLY;   // the server refuses another one
$('lkGo').addEventListener('click', doLookup);
$('lkName').addEventListener('keydown', (e) => { if (e.key === 'Enter') doLookup(); });

async function doLookup() {
  const name = $('lkName').value.trim();
  if (!name) return;
  const current = asking('lookup');
  LAST_LOOKUP = null;
  $('lkOut').dataset.asked = '1';
  $('lkOut').innerHTML = `<div class="card">${stateHtml('loading', t('lk.querying'))}</div>`;
  try {
    const d = await api('/api/lookup?name=' + encodeURIComponent(name) +
      '&resolver=' + encodeURIComponent($('lkResolver').value.trim()));
    if (!current()) return;
    LAST_LOOKUP = d;
    renderLookup(LAST_LOOKUP);
  } catch (e) {
    if (current()) $('lkOut').innerHTML = `<div class="card">${stateHtml('error', e.message)}</div>`;
  }
}

function renderLookup(d) {
  /* Before the first name: what this place answers. */
  if (!d) {
    if (!$('lkOut').dataset.asked) $('lkOut').innerHTML = `<div class="card">${stateHtml('empty', t('lk.empty'))}</div>`;
    return;
  }
  const parts = ['<div class="card">'];
  parts.push(`<div class="alert ${d.is_proxied ? 'ok' : 'info'}"><strong>${esc(msg(d.verdict))}</strong></div>`);
  d.warnings.forEach((w) => parts.push(`<div class="alert warn">${esc(msg(w))}</div>`));
  parts.push('</div><div class="grid2"><div class="card">');

  parts.push('<dl class="kv">' +
    `<dt>${t('lk.queryName')}</dt><dd>${esc(d.name)}${logsLink('domain', d.name, t('lk.whoAsked'))}</dd>` +
    `<dt>${t('lk.matched')}</dt><dd>${d.matched_suffix ? esc(d.matched_suffix) : t('lk.none')}</dd>` +
    `<dt>${t('lk.bareRoot')}</dt><dd>${d.is_bare_root ? t('word.yes') : t('word.no')}</dd>` +
    `<dt>${t('lk.resolver')}</dt><dd>${esc(d.resolver)}</dd>` +
    `<dt>${t('lk.expected')}</dt><dd>${esc(d.spoof_ip || '—')}</dd>` +
    `<dt>${t('lk.spoofedTo')}</dt><dd>${d.spoofed_now ? esc((d.spoofed_to || []).map(ltr).join(LIST_COMMA())) : d.spoofed_now == null ? t('ov.unknown') : t('word.no')}</dd>` +
    '</dl>');

  parts.push('</div><div class="card"><dl class="kv">');
  ['A', 'AAAA', 'HTTPS'].forEach((qt) => {
    const r = d.dig[qt] || {};
    const ans = (r.answers || []).length ? esc(r.answers.join('\n')).replace(/\n/g, '<br>') : t('lk.noAnswer');
    const note = (qt !== 'A' && d.is_proxied && (r.answers || []).length)
      ? ` <span class="tag bad">${t('lk.shouldSuppress')}</span>` : '';
    parts.push(`<dt>dig ${qt}</dt><dd${r.error ? ' class="phrase"' : ''}>${r.error ? esc(msg(r.error)) + '<br>' : ''}${ans}${note}</dd>`);
  });
  parts.push('</dl>');

  if (d.covering_candidates.length) {
    parts.push(`<h2>${t('lk.covering')}</h2><pre class="diff">` +
      esc(d.covering_candidates.join('\n')) + '</pre>');
  }
  parts.push('</div></div>');
  $('lkOut').innerHTML = parts.join('');
}

/* ================= peer diff ================= */
let LAST_PEER = null;

/** When the two lists were last compared and what came of it: in Compare
 *  servers and in Settings, from the same answer (`compared` of the peer).
 *  Times, not ages alone: a page left open does not hear of the next one. */
function comparedHtml(c) {
  const at = (x) => timeSpan(fullTime(x.ts));
  const back = (x) => span(x.age_s == null ? Date.now() / 1000 - x.ts : x.age_s);
  const auto = (c && c.auto) || {};
  const last = lastCompared(c);
  /* The later try that did not work; not one from before another that did. */
  const no = [c && c.failed, auto.failed].filter((f) => f && f.ts > ((last || {}).ts || 0)).sort((a, b) => b.ts - a.ts)[0];
  let level = 'idle', head = t('cmp.none');
  if (c && c.unknown) [level, head] = ['warn', t('set.cmpHalf', { t: at(c) })];
  else if (last && last.stale) head = t('cmp.stale');
  else if (last) {
    if (!last.in_sync) [level, head] = ['warn', t('cmp.differ', { a: last.only_here, b: last.only_there })];
    else [level, head] = last.same_file ? ['ok', t('cmp.same')] : ['warn', t('cmp.names')];
  }
  const said = [];
  if (auto.ts) said.push(t('cmp.auto', { t: at(auto), a: back(auto) }));
  if (c && c.ts && !c.unknown && Math.abs(c.ts - (auto.ts || 0)) > 5) said.push(t('cmp.at', { t: at(c) }));
  if (c && c.next_at) said.push(t('cmp.next', { t: at({ ts: c.next_at }) }));
  return `<div class="cmp-row lv-${level}"><span class="badge">${icon(level)}</span>
      <div><strong>${head}</strong>${said.length ? `<div class="meta">${said.join(' · ')}</div>` : ''}</div></div>`
    + (no ? `<div class="alert warn">${no.reason ? t('set.cmpFailed', { t: at(no), w: esc(msg(no.reason)) })
      : t('set.cmpFailedOnly', { t: at(no) })}</div>` : '');
}
let LAST_PROBE = null;      // whether the other server answers, and how

/* Paired, the comparison goes through the signed API by itself and the SSH
   and paste ways are not offered: they are for servers that are not. */
async function peerProbe() {
  if (!LAST_PROBE) $('peerMeta').textContent = $('peerApiMeta').textContent = fmtWord('loading');
  let d;
  try {
    d = await api('/api/peer/probe');
  } catch (e) {
    LAST_PROBE = null;
    $('peerMeta').textContent = $('peerApiMeta').textContent = e.message;
    return;
  }
  LAST_PROBE = d;
  drawProbeOfPeer(d);
  if (!(d.enabled && d.method === 'api')) return;
  if (d.reachable) await peerCompare(d.name);
  else $('peerOut').innerHTML = '';
}

function drawProbeOfPeer(d) {
  if (!d) return;
  const paired = !!(d.enabled && d.method === 'api');
  $('peerLast').innerHTML = d.enabled ? comparedHtml(d.compared) : '';
  $('peerLast').classList.toggle('hidden', !d.enabled);
  $('peerApiCard').classList.toggle('hidden', !paired);
  $('syncCard').classList.toggle('hidden', !paired);
  $('peerManual').classList.toggle('hidden', paired);
  if (paired) {
    const v = { n: d.name, h: d.host };
    $('peerApiMeta').textContent = d.reachable ? t('peer.apiMeta', v)
      : t('peer.apiDown', { ...v, m: msg(d.message) });
    $('peerApiGo').disabled = !d.reachable;
    return;
  }
  $('peerMeta').textContent = d.enabled
    ? `${d.host ? `${d.name} @ ${d.host}` : d.name || t('peer.other')}: ` +
      (d.reachable ? t('peer.reachable') : t('peer.unreachable') + ' — ' + msg(d.message))
    : msg(d.message);
  $('peerFetch').disabled = !(d.enabled && d.reachable);
}

/** The same names is one thing, the same file another: comments and groups are
 *  lines too. An answer that does not say (a pasted list) knows only names. */
const sameFile = (d) => (d.same_file === undefined ? !!d.my_sha256 && d.my_sha256 === d.their_sha256 : d.same_file);

function renderPeer(d) {
  if (d) $('peerOut').innerHTML = compareHtml(d);
}

/** Two lists beside each other: the pair's, a pasted one, or a reference
 *  server's (it has an `id`), where a difference is information. */
function compareHtml(d) {
  const parts = ['<div class="card">'];
  const names = d.in_sync && !sameFile(d);
  parts.push(d.id ? `<div class="alert ${d.in_sync && sameFile(d) ? 'ok' : 'info'}"><strong>${esc(msg(d.message))}</strong></div>`
    : names ? `<div class="alert info"><strong>${t('cmp.names')}</strong></div>`
      : `<div class="alert ${d.in_sync ? 'ok' : 'warn'}"><strong>${esc(msg(d.message))}</strong></div>`);
  parts.push(`<p class="meta">${esc(t('peer.counts', {
    a: d.my_name, x: d.my_count, b: d.their_name, y: d.their_count }))}</p>`);
  const list = (server, names_, cls) => {
    if (names_.length) {
      parts.push(`<h2>${esc(t('peer.onlyOn', { s: server, n: names_.length }))}</h2>`
        + '<pre class="diff">' + names_.map((s) => `<span class="${cls}">${esc(s)}</span>`).join('\n') + '</pre>');
    }
  };
  list(d.my_name, d.only_mine, 'del');
  list(d.their_name, d.only_theirs, 'add');
  if (d.other_count) {
    const at = (line, group) => esc(line) + (group ? `  <i>@${esc(group)}</i>` : '');
    parts.push(`<h2>${esc(t('rf.otherLines', { n: num(d.other_count) }))}</h2><pre class="diff">`
      + d.other_lines.map((x) => `<span class="del">${at(x.here, x.group_here)}</span>\n<span class="add">${at(x.there, x.group_there)}</span>`).join('\n')
      + '</pre>' + (d.other_count > d.other_lines.length ? `<p class="hint">${t('rf.more', { n: num(d.other_count - d.other_lines.length) })}</p>` : ''));
  }
  parts.push('</div>');
  return parts.join('');
}

$('peerProbe').addEventListener('click', peerProbe);
async function peerCompare(name) {
  $('peerOut').innerHTML = `<div class="card">${stateHtml('loading', t('peer.apiReading', { n: name || PEER_NAME }))}</div>`;
  LAST_PEER = null;
  try { LAST_PEER = await api('/api/peer/diff'); renderPeer(LAST_PEER); }
  catch (e) { $('peerOut').innerHTML = `<div class="card">${stateHtml('error', e.message)}</div>`; }
}

$('peerApiGo').addEventListener('click', () => peerCompare());
$('peerFetch').addEventListener('click', async () => {
  $('peerOut').innerHTML = `<div class="card">${stateHtml('loading', t('peer.fetching'))}</div>`;
  LAST_PEER = null;
  try { LAST_PEER = await api('/api/peer/diff'); renderPeer(LAST_PEER); }
  catch (e) { $('peerOut').innerHTML = `<div class="card">${stateHtml('error', e.message)}</div>`; }
});
$('peerPasteGo').addEventListener('click', async () => {
  LAST_PEER = null;
  try {
    LAST_PEER = await api('/api/peer/paste', {
      method: 'POST', body: { text: $('peerPaste').value, peer_name: PEER_NAME },
    });
    renderPeer(LAST_PEER);
  } catch (e) {
    $('peerOut').innerHTML = `<div class="card"><div class="alert error">${esc(e.message)}</div></div>`;
  }
});

/* ================= backups ================= */
let BACKUPS = null;
/** When a backup was made, which its name says; what the file's own date is,
 *  on hover (the list's, as a rule: a backup keeps it). */
function madeCell(b) {
  const l = ltr(fullTime(b.mtime));
  const more = [t('hc.ago', { a: ago(b.at) }), b.at_from === 'name' ? t('bk.made', { t: ltr(fullTime(b.at)), l }) : t('bk.madeFile', { l })];
  return `<td${timeAttrs(fullTime(b.at), more.join(' · '))}>${dateTime(b.at)}</td>`;
}
function madeLine(name) {
  const b = BACKUPS && BACKUPS.backups.find((x) => x.name === name);
  if (!b) return '';
  const l = timeSpan(fullTime(b.mtime));
  return `<p class="meta">${b.at_from === 'name' ? t('bk.made', { t: timeSpan(fullTime(b.at)), l }) : t('bk.madeFile', { l })}</p>`;
}
async function loadBackups() {
  await readList('bk', { path: '/api/backups',
    state: (kind, text) => { $('bkBody').innerHTML = emptyRow(4, text, kind); $('bkMeta').textContent = ''; },
    show: (d) => { BACKUPS = d; renderBackups(); } });
}
function renderBackups() {
  if (!BACKUPS) return;
  const d = BACKUPS;
  $('bkMeta').textContent = d.backups.length === 1 ? t('bk.countOne', { d: ltr(d.dir) })
    : t('bk.count', { n: d.backups.length, d: ltr(d.dir) });
  $('bkBody').innerHTML = d.backups.length ? d.backups.map((b) => `<tr>
    <td class="name"><bdi>${esc(b.name)}</bdi>${b.manual ? `<div class="bk-note"><span class="tag ok">${t('bk.manual')}</span> <bdi>${esc(b.note)}</bdi></div>` : ''}</td>${madeCell(b)}
    <td class="num">${bytes(b.size)}</td>
    <td class="acts"><button class="ghost" data-bk="${esc(b.name)}">${t('bk.diffBtn')}</button>${
  READONLY ? '' : ` <button class="ghost" data-bkget="${esc(b.name)}">${t('bk.get')}</button>`}</td>
  </tr>`).join('') : emptyRow(4, t('bk.none'));
  $('bkBody').querySelectorAll('button[data-bk]').forEach((b) => {
    b.addEventListener('click', () => showBackup(b.dataset.bk));
  });
}

/* The backup that was compared last: { name, text, plan, busy, done }. All of
   it is drawn again in another language. */
let BK = null;

async function showBackup(name) {
  if (BK && BK.busy) return;    // one is being restored: its result comes here
  const current = asking('backup');
  const el = $('bkDiff');
  asking('restore');            // a preview of the last one is not waited for
  BK = null;
  el.dataset.loaded = '1';
  el.textContent = fmtWord('loading');
  $('bkRestore').innerHTML = '';
  let text;
  try {
    text = await api('/api/backups/diff?name=' + encodeURIComponent(name), { plain: true });
  } catch (e) {
    if (!current()) return;
    el.textContent = '';
    $('bkRestore').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
    return;
  }
  if (!current()) return;
  BK = { name, text };
  drawBackup();
}

function drawBackup() {
  const el = $('bkDiff');
  if (!BK) { if (!el.dataset.loaded) el.textContent = t('bk.select'); return; }
  const { name, text } = BK;
  el.dataset.loaded = '1';
  el.innerHTML = text.trim() ? diffHtml(text) : esc(t('bk.identical'));
  /* Like any other change: a preview against the list now, then the
     backup's name typed to confirm. */
  keepTyped($('bkRestore'), () => {
    $('bkRestore').innerHTML = `${madeLine(name)}<div class="btn-line">
      <button id="bkPlan" class="danger" ${WRITES}>${esc(t('bk.planBtn', { n: name }))}</button></div>
      <div id="bkPlanOut"></div>`;
    if (BK.plan) renderRestore(true);
  });
  $('bkPlan').addEventListener('click', () => planRestore(name));
}

async function planRestore(name) {
  if (BK && BK.busy) return;    // it is being restored: its result comes here
  const current = asking('restore');
  BK = { name, text: BK ? BK.text : '' };
  $('bkPlanOut').innerHTML = stateHtml('loading', t('bk.planning'));
  let p;
  try {
    p = await api('/api/backups/restore/preview', { method: 'POST', body: { name } });
  } catch (e) {
    if (current()) $('bkPlanOut').innerHTML = stateHtml('error', e.message);
    return;
  }
  if (!current()) return;       // another backup, or another preview, was asked for meanwhile
  BK.plan = p;
  renderRestore();
}

function renderRestore(again) {
  const { name, plan: p } = BK, box = $('bkPlanOut'), mine = BK;
  const parts = [];
  if (p.blockers.length) {
    parts.push(`<div class="alert error"><strong>${t('allow.refused')}</strong><ul>` +
      p.blockers.map((b) => `<li>${esc(msg(b))}</li>`).join('') + '</ul></div>');
  }
  p.warnings.forEach((w) => parts.push(`<div class="alert warn">${esc(msg(w))}</div>`));
  if (p.ok) {
    parts.push(`<p>${esc(t('bk.planWhat', { n: name }))}</p><pre class="diff">${diffHtml(p.diff)}</pre>`);
    parts.push(applyWarn(p));
    if (p.peer_reminder) parts.push(`<div class="alert info">${esc(msg(p.peer_reminder))}</div>`);
    parts.push(`<div class="confirm-row">
      <label for="bkConfirm" class="lbl">${t('allow.typeToConfirm', { t: esc(p.target) })}</label>
      <input id="bkConfirm" size="28" autocomplete="off" dir="ltr">
      <button id="bkGo" class="danger" ${WRITES}>${esc(t('bk.restoreBtn', { n: name }))}</button>
    </div><div id="bkOut"></div>`);
  }
  box.innerHTML = parts.join('');
  if (!p.ok) return;
  const out = () => {
    const r = mine.done;
    $('bkGo').disabled = READONLY || !!(mine.busy || r);
    if (r) {
      $('bkOut').innerHTML = outcomeHtml(r.ok, `<strong>${!r.ok ? t('allow.failed')
        : r.names_same ? t('bk.restoredSame') : (p.restart_units || []).length ? t('bk.restored') : t('bk.restoredNo')}</strong>
        ${[r.error, r.not_asked].filter(Boolean).map((m) => esc(msg(m))).join(' ')}<ul>${stepList(r.steps)}</ul>`);
      offerSync('bkOut', r);
    }
  };
  const go = async () => {
    if (mine.busy || mine.done) return;         // Enter twice is one restore
    mine.busy = true;
    $('bkGo').disabled = true;
    try {
      mine.done = await api('/api/backups/restore', {
        method: 'POST', body: { token: p.token, confirm: $('bkConfirm').value.trim() },
      });
      mine.busy = false;
      if (BK === mine) out();
      loadBackups(); loadChanges(); loadStatus();
    } catch (e) {
      /* A typo keeps the preview: the server holds the plan a while. */
      mine.busy = false;
      if (BK !== mine) return;
      $('bkOut').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
      wrongWord($('bkConfirm'), p.target);
      $('bkGo').disabled = false;
    }
  };
  $('bkGo').addEventListener('click', go);
  $('bkConfirm').addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
  out();
  if (!again) $('bkConfirm').focus();
}
$('bkReload').addEventListener('click', loadBackups);

/* ================= port watch ================= */
let pwTimer = null;
let LAST_PW = null;

let PW_FAILED = false;      // the last round did not come

async function pollPortwatch() {
  const current = asking('portwatch');
  if (!LAST_PW && !PW_FAILED) $('pwOut').innerHTML = `<div class="card">${stateHtml('loading', t('pw.waiting'))}</div>`;
  let d;
  try {
    d = await api('/api/portwatch');
  } catch (e) {
    if (!current()) return;
    PW_FAILED = true;
    $('pwOut').innerHTML = `<div class="card">${stateHtml('error', e.message)}</div>`;
    pwAgain(5000);
    return;
  }
  if (!current()) return;
  PW_FAILED = false;
  LAST_PW = d;
  renderPortwatch(d);
}

/** The next round, while the panel is open and in view. */
function pwAgain(ms) {
  clearTimeout(pwTimer);
  if (TAB === 'ports' && !document.hidden) pwTimer = setTimeout(pollPortwatch, ms);
}

function renderPortwatch(d) {
  if (!d) return;
  const parts = ['<div class="card">'];
  $('pwStop').classList.toggle('hidden', !d.running);
  $('pwStart').disabled = READONLY || !d.available || !d.config_enabled;
  const off = [d.config_enabled ? '' : t('pw.disabled'), d.available ? '' : esc(msg(d.unavailable_reason))].filter(Boolean);
  if (off.length) parts.push(`<div class="alert info">${off.join('<br>')}</div>`);
  if (d.error) parts.push(`<div class="alert warn"><bdi>${esc(msg(d.error))}</bdi></div>`);

  let line = d.running ? t('pw.capturing') : t('pw.stopped');
  if (d.running) {
    line += ' ' + t('pw.detail', {
      i: d.interface, s: Math.round(d.runtime_s), m: d.max_runtime_s, p: d.pending });
  }
  line += ' · ' + t('pw.ignoring', { p: (d.ignore_ports || []).join(', ') });
  parts.push(`<p class="meta">${esc(line)}</p>`);

  if (d.rows && d.rows.length) {
    parts.push('<div class="scroll tall"><table class="t"><thead><tr>' +
      `<th>${t('col.client')}</th><th>${t('col.dest')}</th><th class="num">${t('col.port')}</th>` +
      `<th class="num">${t('col.unans')}</th><th class="num">${t('col.ans')}</th><th>${t('col.reading')}</th>` +
      '</tr></thead><tbody>' +
      d.rows.map((r) => `<tr data-row-id="${esc(`${r.client_ip} ${r.dst_ip} ${r.dport}`)}" class="${r.unanswered ? 'problem' : ''}">
        <td>${ipCell(r.client_ip, NOW)}</td><td>${esc(r.dst_ip)}</td>
        <td class="num">${r.dport}</td><td class="num">${num(r.unanswered)}</td>
        <td class="num">${num(r.answered)}</td>
        <td class="wrap phrase">${esc(msg(r.verdict))}</td></tr>`).join('') +
      '</tbody></table></div>');
  } else if (d.running) {
    parts.push(stateHtml('empty', t('pw.noneYet')));
  }
  parts.push('</div>');
  patch($('pwOut'), parts.join(''));

  clearTimeout(pwTimer);
  if (d.running) pwAgain(2000);
}

/* Hidden, the 2 s rounds stop; back in view, they go on where they were. */
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && TAB === 'ports' && (PW_FAILED || (LAST_PW && LAST_PW.running))) pollPortwatch();
});

$('pwStart').addEventListener('click', async () => {
  asking('portwatch');            // a round on its way is from before this
  try {
    LAST_PW = await api('/api/portwatch', {
      method: 'POST', body: { action: 'start', client_ip: $('pwClient').value.trim() },
    });
    renderPortwatch(LAST_PW);
  } catch (e) { $('pwOut').innerHTML = `<div class="card"><div class="alert error">${esc(e.message)}</div></div>`; }
});
$('pwStop').addEventListener('click', async () => {
  asking('portwatch');
  try {
    LAST_PW = await api('/api/portwatch', { method: 'POST', body: { action: 'stop' } });
    renderPortwatch(LAST_PW);
  } catch (e) { pwAgain(2000); }     // it still runs: the next round says how it stands
});

/* ================= logs ================= */
$('logWhich').addEventListener('change', loadLog);
$('logGo').addEventListener('click', loadLog);

async function loadLog() {
  const which = $('logWhich').value;
  const lines = $('logLines').value;
  const current = asking('log');
  $('logOut').textContent = t('logs.loading');
  $('logErr').innerHTML = '';
  try {
    const text = await api(`/api/logs/${encodeURIComponent(which)}?lines=${encodeURIComponent(lines)}`,
      { plain: true });
    if (!current()) return;
    $('logOut').textContent = text;
    READ.log = { ts: Date.now() / 1000, key: '', error: '' };
    drawRead('log');
  } catch (e) {
    if (!current()) return;
    delete READ.log;
    drawRead('log');
    $('logOut').textContent = '—';
    $('logErr').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
  }
}

/** What the system logged just before a service was last stopped. */
async function showLastStop(unit) {
  const out = $('logOut'), current = asking('log');
  out.textContent = t('logs.loading');
  $('logErr').innerHTML = '';
  delete READ.log;
  drawRead('log');
  showTab('service-logs');
  try {
    const r = await api(`/api/services/${encodeURIComponent(unit)}/last-stop`);
    if (!current()) return;
    const said = r.error ? msg(r.error) : r.stopped_at ? t('logs.lastStop', { u: unit, w: dateTime(r.stopped_at) })
      : t('logs.noStop', { u: unit });
    // The log box is left-to-right; a Persian sentence in it is not.
    out.textContent = (LANG === 'fa' ? `\u2067${said}\u2069` : said) +
      (r.lines.length ? '\n\n' + r.lines.join('\n') : '');
  } catch (e) {
    if (current()) out.textContent = e.message;
  }
}


/* ================= role ================= */
function applyRole() {
  const chip = $('roleChip');
  if (READONLY) {
    const hint = t(SEES_LOGS ? 'role.supportHint' : 'role.viewerHint');
    chip.textContent = t(SEES_LOGS ? 'role.support' : 'role.viewer');
    chip.className = 'chip warn';
    chip.title = hint;
    document.querySelectorAll('[data-writes]').forEach((el) => {
      el.disabled = true;
      el.title = hint;
    });
  } else {
    chip.className = 'chip hidden';
  }
}

/* ================= events ================= */
let EVENTS = null;
let ACK_NO = null;          // { id, why }: what the server said to an Acknowledge

/** Most subjects are names (a service, a file). These are descriptions. */
function subjectOf(fingerprint, subject) {
  const [kind, check] = fingerprint.split(':');
  if (kind === 'health' && CHECKS[check]) return CHECKS[check].name();
  if (fingerprint === 'traffic:problem_rate') return t('events.failures');
  if (fingerprint === 'dnsdist:console') return t('ov.dnsdist');
  if (fingerprint === 'identity:public_ip') return t('ov.spoof');
  if (fingerprint === 'identity:clone') return t('events.clone');
  if (fingerprint === 'dashboard:status') return t('events.status');
  if (fingerprint === 'tls:certificate') return t('events.certificate');
  if (fingerprint === 'usage:unusual') return t('tab.unusual');
  if (fingerprint === 'net:tunnel') return t('events.tunnel');
  if (fingerprint === 'games:red') return t('events.redGames');
  return subject;
}

const icon = (name) => `<svg class="i" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const LIST_COMMA = () => (LANG === 'fa' ? '، ' : ', ');

/** What is wrong, in a few words: a check that found several things says how
 *  many, because they are one problem. `f`: a finding, or an event. */
function headline(f) {
  const id = f.fingerprint || f.id;
  const parts = f.parts || [], name = subjectOf(id, f.subject || f.kind);
  if (parts.length > 1) {
    const n = parts.length;
    return name + ': ' + (id === 'health:unbound' ? t('hc.deviations', { n }) : t('hc.problems', { n }));
  }
  const short = msg(parts.length ? parts[0].short : f.short);
  return short ? name + ': ' + short : name;
}

/** One problem, for the overview and the events. `end`: a button or a tag;
 *  `more`: what stands under its text. */
function problemRow(f, since, end, more) {
  const lv = { critical: 'bad', warning: 'warn' }[f.severity] || 'idle';
  const srv = f.server ? srvTags(f) : '';
  return `<div class="problem-row lv-${lv}" data-row-id="${esc(`${f.server || ''}${f.fingerprint || f.id}`)}">${icon(lv)}
    <div><strong>${esc(headline(f))}</strong> ${srv} <span class="meta">${esc(since)}</span>
    ${saidOfEach(f)}${more || ''}</div>${end || ''}</div>`;
}
/** What it says; of both servers, once if they say the same. */
function saidOfEach(f) {
  const said = (x) => partsHtml(x.parts, x.detail ? msg(x.detail) : LANG === 'fa' ? x.detail_fa || x.detail_en : x.detail_en);
  const all = (f.by || []).map((x) => [x, said(x)]);
  return all.length < 2 || all.every(([, html]) => html === all[0][1]) ? said(f)
    : all.map(([x, html]) => `<div class="problem-each">${srvTag(x)} ${html}</div>`).join('');
}
function nothingWrong() {
  return `<div class="problem-row lv-ok">${icon('ok')}<div><strong>${t('events.none')}</strong></div></div>`;
}

/** All that a check found, or the one sentence. */
function partsHtml(parts, detail) {
  if (!parts || !parts.length) return `<p>${esc(detail)}</p>`;
  if (parts.length === 1) return `<p>${esc(msg(parts[0].detail))}</p>`;
  return `<ul>${parts.map((p) => `<li>${esc(msg(p.detail))}</li>`).join('')}</ul>`;
}

/** The worst that was measured while it lasted, once it is better again. */
function worstHtml(e) {
  const now = new Map((e.resolved_at ? [] : e.parts || []).filter((p) => p.peak).map((p) => [`${p.key} ${p.peak.of}`, p.peak.value]));
  const rows = (e.worst || []).filter((w) => !(now.get(`${w.key} ${w.of}`) >= w.value));
  return !rows.length ? '' : `<p class="meta">${rows.map((w) => t('events.worst', { w: `<bdi>${esc(msg(w.said))}</bdi>`, t: esc(ltr(clock(w.at))) })).join('<br>')}</p>`;
}

/** The same trouble on both is one row: when it was on each. */
const bothTimes = (e) => ((e.by || []).length < 2 ? '' : `<p class="meta">${e.by.map((x) => `${srvTag(x)} ${timeSpan(fullTime(x.started_at))} – ${
  x.resolved_at ? timeSpan(fullTime(x.resolved_at)) : '…'}`).join('<br>')}</p>`);

function severityWord(sev) {
  return sev === 'critical' ? t('sev.critical') : sev === 'warning' ? t('sev.warning') : t('sev.info');
}
function dur(from, to) {
  return span((to || Date.now() / 1000) - from);
}

function onEvents(d) {
  if (!d) return;
  updateEventBadge(d.open || []);
  announce('events', d);
  if (!EVENTS) return;
  /* One opened or ended: the list under it has to say so too. */
  const ids = (list) => ownEvents(list).map((e) => e.id).sort().join();
  const moved = ids(d.open) !== ids(EVENTS.open);
  /* Of both, this says it of one: they are read again. */
  if (!EVENTS.planned_by) EVENTS.open = d.open;
  if (TAB !== 'events') return;       // it is read again when it is opened
  renderEvents();
  if (moved) loadEvents();
}

/** Those of this server: the badge is on every page, and counts these. */
const ownEvents = (list) => (list || []).filter((e) => e.here !== false);
function updateEventBadge(all) {
  const btn = $('eventsBtn'), open = ownEvents(all);
  const n = (open || []).length;
  $('eventsCount').textContent = num(n);
  btn.title = t('hdr.events') + (bothOn() ? `. ${bothWord('hereTip', { a: ltr(hereName()) })}` : '');
  btn.classList.toggle('hidden', n === 0);
  const worst = (open || []).some((e) => e.severity === 'critical') ? 'crit'
    : (open || []).some((e) => e.severity === 'warning') ? 'warn' : 'info';
  btn.className = 'badge-btn ' + worst + (n === 0 ? ' hidden' : '');
}

$('eventsBtn').addEventListener('click', () => {
  showTab('events');
});

async function loadEvents() {
  await readList('ev', { read: (soon) => (bothOn() ? bothRead('ev', 'events', { limit: 200, open_only: false }, { tab: 'events', soon }) : api('/api/events?limit=200')),
    state: (kind, text) => {
      patch($('evOpen'), stateHtml(kind, text, 2));
      patch($('evHistory'), emptyRow(5 + bothOn(), text, kind, 8));
    },
    show: (d) => { EVENTS = d; renderEvents(); } });
}

/** This server's, for the badge and "since": while no list of both is open. */
async function loadOwnEvents() {
  const current = asking('own-events');
  let d;
  try { d = await api('/api/events?limit=200'); } catch (e) { return; }
  if (!current() || EVENTS || !d.enabled) return;
  EVENTS = d;
  updateEventBadge(d.open || []);
  announce('events', d);
}
document.addEventListener('sd:both', (e) => {
  if (e.detail !== 'choice' || !ALERTS_ENABLED) return;
  EVENTS = null;
  loadOwnEvents();
});

async function acknowledge(b) {
  const id = +b.dataset.id;
  ACK_NO = null;
  b.disabled = true;
  try { await api('/api/events/ack', { method: 'POST', body: { id } }); }
  catch (e) { ACK_NO = { id, why: e.message }; }
  b.disabled = false;
  await loadEvents();
}

function renderEvents() {
  if (!EVENTS) return;
  const d = EVENTS;
  if (!d.enabled) {
    patch($('evOpen'), stateHtml('empty', t('events.disabled')));
    patch($('evHistory'), emptyRow(5 + bothOn(), t('events.disabled')));
    return;
  }
  const open = d.open || [];
  updateEventBadge(open);

  /* What is written and acknowledged belongs to the server that has it. */
  const mine = (e) => e.here !== false;
  const end = (e) => (!mine(e) ? '' : e.acked_at ? `<span class="tag ok">${t('events.acked')}</span>`
    : READONLY ? '' : `<button class="ghost ev-ack" data-id="${e.id}">${t('events.ack')}</button>`);
  const no = (e) => (ACK_NO && ACK_NO.id === e.id ? `<p class="bad-text" role="alert">${esc(ACK_NO.why)}</p>` : '');
  const planned = (d.planned_by || []).filter((p) => !p.here && p.planned).map((p) => `<p class="hint">${srvTag(p)} ${
    esc(bothWord('planned', { t: shortTime(fullTime(p.planned.until, false)), r: p.planned.reason }))}</p>`).join('');
  patch($('evOpen'), planned + (open.length ? open.map((e) => problemRow(e, t('events.since', { d: dur(e.started_at) }), end(e), worstHtml(e) + bothTimes(e) + no(e) + (mine(e) ? underProblem(e, true) : ''))).join('')
    : nothingWrong()));
  $('evOpen').querySelectorAll('.ev-ack').forEach((b) => { b.onclick = () => acknowledge(b); });

  const rows = d.recent || [];
  patch($('evHistory'), rows.length ? rows.map((e) => `<tr data-row-id="${mine(e) ? '' : 'b'}${e.id}">
    <td><span class="tag ${e.severity === 'critical' ? 'bad'
      : e.severity === 'warning' ? 'warn' : ''}">${esc(severityWord(e.severity))}</span></td>
    ${bothOn() ? `<td class="srv-td">${e.server ? srvTags(e) : srvTag({ server: hereName(), here: true })}</td>` : ''}${timeCell(e.started_at, {})}
    <td>${esc(dur(e.started_at, e.resolved_at))}${e.resolved_at
      ? ` <span class="meta">${esc(t('events.until')).replace('%t', () => timeSpan(fullTime(e.resolved_at)))}</span>` : ' …'}</td>
    <td class="name">${esc(subjectOf(e.fingerprint, e.subject || e.kind))}${e.kind === 'activity' && SEES_LOGS ? ` <a class="link lg-xlink" href="#logs">${t('ov.open')}</a>` : ''}</td>
    <td class="wrap phrase">${esc(LANG === 'fa' ? (e.detail_fa || e.detail_en) : e.detail_en)}${worstHtml(e)}${bothTimes(e)}${e.resolved_at && mine(e) ? underProblem(e, false) : ''}</td>
  </tr>`).join('') : emptyRow(5 + bothOn(), t('events.none')));

  putDrafts();

  const notif = (d.notifiers || []).filter((n) => n !== 'log');
  $('evMeta').textContent = notif.length
    ? t('events.notifiers', { n: notif.join(', ') })
    : t('events.inAppOnly');
}
$('evReload').addEventListener('click', loadEvents);

/* ================= traffic ================= */
let TRAFFIC = null;

/** `asked`: a question of before; without it, what the fields say. */
async function loadTraffic(asked) {
  if (!HISTORY_ENABLED) {
    $('trChart').innerHTML = stateHtml('empty', t('traffic.historyOff'));
    $('trClients').innerHTML = emptyRow(5, t('traffic.historyOff'));
    $('trSnis').innerHTML = emptyRow(4, t('traffic.historyOff'));
    return;
  }
  const { hours, ip } = LAST_ASKED.tr = asked || { hours: $('trHours').value, ip: $('trClient').value.trim() };
  const user = userOf(ip);
  await readList('tr', { key: `${hours} ${ip}`,
    read: (soon) => (!user ? askTraffic(hours, ip, { slot: 'tr', tab: 'traffic', soon })
      : bothOn() ? bothRead('tr', 'user-traffic', { user, hours: Number(hours) }, { tab: 'traffic', soon })
        : api('/api/names/traffic', { method: 'POST', body: { user, hours: Number(hours) } })),
    state: (kind, text) => {
      TRAFFIC = null;             // of another range: not under this one
      $('trChart').innerHTML = stateHtml(kind, text);
      $('trMeta').textContent = '';
      $('trClients').innerHTML = emptyRow(5, text, kind);
      $('trSnis').innerHTML = emptyRow(4, text, kind);
    },
    show: (d) => { TRAFFIC = { ...d, client_ip: ip }; renderTraffic(); } });
}

function renderTraffic() {
  if (!TRAFFIC) return;
  const d = TRAFFIC, ofUser = d.users !== undefined;
  $('trWho').innerHTML = !ofUser ? (d.client_ip ? whoList(d.client_ip, -3600 * d.hours, NOW) : '')
    : !d.user ? userPicks(d, 'data-tr-user')
      : `<div class="who-all"><span class="meta">${t('traffic.user', { u: whoName(d.user) })}</span>${d.spans.slice(0, 20).map((s) =>
        `<span class="who-line">${ipCell(s.ip)} <span class="who-at">${esc(whoAlways(s))}</span></span>`).join('')}${spansMore(d)}</div>`;
  drawTraffic($('trChart'), d, 260, true);
  const pr = d.problem_rate || {};
  $('trMeta').textContent = t('traffic.summary', {
    c: pr.conns || 0, p: pr.problems || 0, r: pct(pr.rate || 0),
  }) + (pr.unused ? t('traffic.unused', { n: pr.unused }) : '')
    + (d.unused_since > d.ts - 3600 * d.hours ? t('traffic.unusedSince', { d: shortTime(fullTime(d.unused_since, false)) }) : '')
    + (d.by ? ` · ${bySaid(d, (x) => num(x.conns))}` : '');

  const cells = (r, sub) => `<td class="num">${num(r.conns)}</td>
        <td class="num">${num(r.problems)}</td>
        <td class="num">${bytes((r.from_origin || 0) + (r.to_origin || 0))}</td>
        <td>${r.user || (r.client_ip && !sub) ? `<button class="ghost" data-dbg="${esc(r.user || r.client_ip)}">${t('dbg.watch')}</button>` : ''}</td>`;
  const line = (r) => `<td class="num">${num(r.conns)}</td><td class="num">${num(r.problems)}</td><td class="num">${bytes(trafficOf(r))}</td>`;
  $('trClients').innerHTML = d.top_users && (d.top_users.length || d.unsure)
    ? userRows('tr', d.top_users, { ...d, cells, size: trafficOf, tint: (r) => (unusual(r) ? 'problem' : '') })
    : (d.top_clients || []).length
      ? d.top_clients.map((r) => `<tr class="${unusual(r) ? 'problem' : ''}">
        ${srvFirst(r, ofUser && whoFirst() ? ipCell(r.client_ip) : ipCell(r.client_ip, -3600 * d.hours, NOW), `tr ${r.client_ip}`)}${cells(r)}</tr>${
        srvRows(r, `tr ${r.client_ip}`, (x) => cells(x, true))}`).join('')
      : emptyRow(5, t('traffic.empty'));
  $('trClients').querySelectorAll('button[data-dbg]').forEach((b) => {
    b.addEventListener('click', () => {
      showTab('debug');
      $('dbgClient').value = b.dataset.dbg;
      dbgAsk(b.dataset.dbg);
    });
  });

  $('trSnis').innerHTML = (d.top_snis || []).length
    ? d.top_snis.map((r) => `<tr class="${unusual(r) ? 'problem' : ''}">
        <td class="name">${nameCell(r.sni)}${srvFold(r, `trs ${r.sni}`)}</td>${line(r)}
      </tr>${srvRows(r, `trs ${r.sni}`, line)}`).join('')
    : emptyRow(4, t(ofUser ? 'traffic.noSnis' : 'traffic.empty'));
}
$('trWho').addEventListener('click', (e) => {
  const u = e.target.closest('[data-tr-user]');
  if (u) { $('trClient').value = u.dataset.trUser; loadTraffic(); }
});
suggest($('trClient'), () => loadTraffic());
/* Users in place of addresses, or addresses again: every word, and the lists. */
document.addEventListener('sd:first', () => {
  FEED_USER = null;
  applyLang();
  const tr = LAST_ASKED.tr;
  /* No names any more: a user is nothing to ask for, and a name goes into no
     address of a request. */
  if (tr && tr.ip && !NAMES && !looksLikeIp(tr.ip)) { tr.ip = ''; $('trClient').value = ''; }
  if (tr) loadTraffic(tr);
  feedUser();
});
$('trReload').addEventListener('click', () => loadTraffic());
$('trHours').addEventListener('change', () => loadTraffic());
$('trClient').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadTraffic(); });

const trafficOf = (r) => (r.from_origin || 0) + (r.to_origin || 0);
/** A few failures are normal, so only a share that would alert is tinted. */
function unusual(r) {
  return r.conns > 0 && r.problems / r.conns >= (OV ? OV.threshold : 0.25);
}

/* ================= audit ================= */
let AUDIT = null, REGISTRY = null;

async function loadAudit(asked) {
  const key = LAST_ASKED.au = asked || `&action=${encodeURIComponent($('auAction').value.trim())}` +
    `&who=${encodeURIComponent($('auWho').value.trim())}`;
  await readList('au', { key, path: '/api/audit?limit=300' + key,
    state: (kind, text) => {
      AUDIT = null;
      $('auBody').innerHTML = emptyRow(6, text, kind);
      $('auMeta').textContent = '';
    },
    show: (d) => { AUDIT = d; renderAudit(); } });
}

/** What was done, in words; the log's own name of it on hover. Names this
 *  page does not know (a newer server) are shown as they are. */
const ACTIONS = {
  add: () => t('au.add'), disable: () => t('au.disable'), enable: () => t('au.enable'),
  move: () => t('au.move'), tag: () => t('au.move'), dedupe: () => t('au.dedupe'), redundant: () => t('au.redundant'),
  'group-rename': () => t('au.rename'), undo: () => t('au.undo'), activate: () => t('au.activate'),
  'group-disable': () => t('au.groupOff'), 'group-enable': () => t('au.groupOn'),
  sync: () => t('au.sync'), restore: () => t('au.restore'),
  'domains:export': () => t('au.export'), 'backup:make': () => t('au.bkMake'), 'backup:download': () => t('au.bkGet'),
  login: () => t('au.login'),
  logout: () => t('au.logout'), 'health-check': () => t('au.check'), 'ack-event': () => t('au.ack'),
  probe: () => t('au.probe'), 'portwatch:start': () => t('au.pwStart'), 'portwatch:stop': () => t('au.pwStop'),
  'logs:search': () => t('au.logsSearch'), 'logs:export': () => t('au.logsExport'),
  'logs:download': () => t('au.logsDownload'), 'logs:now': () => t('au.logsNow'), logs: () => t('au.logs'),
  update: () => t('au.update'), reconfigure: () => t('au.reconfigure'), firewall: () => t('au.firewall'),
  'settings:access': () => t('au.access'), 'settings:identity': () => t('au.identity'),
  'settings:accept-identity': () => t('au.acceptId'), 'settings:health': () => t('au.role'),
  'settings:peer': () => t('au.peer'), 'settings:peer-pair': () => t('au.pair'),
  'settings:peer-unpair': () => t('au.unpair'), 'settings:peer-offer': () => t('au.offer'),
  'peer-test': () => t('au.peerTest'), 'peer:moved': () => t('au.peerMoved'),
  'peer:tell-moved': () => t('au.peerMoved'), 'settings:ping': () => t('au.ping'),
  'settings:ping-test': () => t('au.pingTest'), 'activity:settings': () => t('au.activity'),
  'activity:gap-notice': () => t('au.gapSeen'), 'logs-account:set': () => t('au.logsAccount'),
  'logs-account:remove': () => t('au.logsAccount'),
  'activity:on': () => t('au.recordOn'), 'activity:off': () => t('au.recordOff'), 'update-check': () => t('au.updateCheck'),
  'sync:push': () => t('au.syncPush'), 'sync:pull': () => t('au.syncPull'), 'peer:pair': () => t('au.pair'),
  'peer:synced-from-me': () => t('au.syncedFromMe'), 'domains/apply': () => t('au.apply'), 'domains/apply-both': () => t('au.applyBoth'),
  portwatch: () => t('au.portwatch'),
  'user:add': () => t('au.userAdd'), 'user:remove': () => t('au.userRemove'), 'user:disable': () => t('au.userOff'),
  'user:support-export': () => t('au.supportExport'), 'destination:hide': () => t('au.destHide'), 'destination:show': () => t('au.destShow'),
  'user:enable': () => t('au.userOn'), 'user:password': () => t('au.userPass'), 'user:role': () => t('au.userRole'),
  'token:add': () => t('au.tokenAdd'), 'token:revoke': () => t('au.tokenRevoke'), 'token:extend': () => t('au.tokenExtend'), 'token:use': () => t('au.tokenUse'),
  'webhook:set': () => t('au.hookSet'), 'webhook:remove': () => t('au.hookRemove'),
  'webhook:secret': () => t('au.hookSecret'), 'webhook:test': () => t('au.hookTest'),
  'telegram:set': () => t('au.tgSet'), 'telegram:how': () => t('au.tgHow'), 'telegram:remove': () => t('au.tgRemove'), 'telegram:test': () => t('au.tgTest'), 'telegram:topics': () => t('au.tgTopics'),
  'same:on': () => t('au.sameOn'), 'same:off': () => t('au.sameOff'), 'same:now': () => t('au.sameNow'), 'same:look': () => t('au.sameLook'), 'same:leave-out': () => t('au.sameLeave'), 'same:settle': () => t('au.sameSettle'), 'same:take-in': () => t('au.sameTake'),
  'same:put-back': () => t('au.sameBack'), 'same:replaced': () => t('au.sameReplaced'), 'update-peer': () => t('au.updPeer'), 'peer:update': () => t('au.peerUpd'), 'settings:peer-updates': () => t('au.peerUpdates'), 'settings:peer-same': () => t('au.peerSame'), 'settings:peer-view': () => t('au.peerView'),
  'offer:decline': () => t('au.ofNo'), 'neighbour:set': () => t('au.nbSet'), 'neighbour:remove': () => t('au.nbRemove'), 'neighbour:test': () => t('au.nbTest'), 'peer:way': () => t('au.peerWay'),
  'reference:add': () => t('au.refAdd'), 'reference:remove': () => t('au.refRemove'), 'reference:auto': () => t('au.refAuto'),
  'planned:begin': () => t('au.plannedOn'), 'planned:end': () => t('au.plannedOff'),
  'names:set': () => t('au.namesSet'), 'names:test': () => t('au.namesTest'), 'names:switch': () => t('au.namesSwitch'),
  'names:remove': () => t('au.namesRemove'), 'names:forget': () => t('au.namesForget'),
  'unusual:known': () => t('au.unKnown'), 'unusual:not-known': () => t('au.unKnown'), 'group:kind': () => t('au.groupKind'),
  'group:say': () => t('au.groupSay'), 'group:kinds': () => t('au.groupKinds'), 'group:kinds-remove': () => t('au.groupKinds'), 'group:part': () => t('au.groupPart'), 'group:export': () => t('au.groupExport'), 'group:import': () => t('au.groupImport'),
  'test:try': () => t('au.testTry'), 'test:add': () => t('au.testAdd'), 'test:remove': () => t('au.testRemove'),
  'missing:look': () => t('au.missLook'), 'missing:not-this': () => t('au.missNot'), 'missing:maybe-this': () => t('au.missBack'),
  'usage:table': () => t('tab.usage'), 'usage:what-if': () => t('tab.usage'), 'usage:one': () => t('tab.usage'), 'usage:export': () => t('tab.usage'), 'unusual:unknown': () => t('tab.unusual'),
  'note:add': () => t('au.noteAdd'), 'note:remove': () => t('au.noteRemove'),
};
const OUTCOMES = {
  ok: () => t('au.o.ok'), applied: () => t('au.o.ok'), failed: () => t('au.o.failed'),
  refused: () => t('au.o.refused'), started: () => t('au.o.started'), kept: () => t('au.o.kept'),
  undone: () => t('au.o.undone'), reverted: () => t('au.o.reverted'), 'peer-failed': () => t('au.o.peerFailed'),
  dismissed: () => t('au.o.dismissed'), 'not-found': () => t('au.o.notFound'), superseded: () => t('au.o.superseded'),
  ran: () => t('au.o.ok'), 'rolled-back': () => t('au.o.rolledBack'), interrupted: () => t('au.o.interrupted'), broken: () => t('au.o.broken'),
  True: () => t('au.o.canProxy'), False: () => t('au.o.cannotProxy'), None: () => t('au.o.notSure'),
};
const SAME_PARTS = { groups: () => t('tab.groupset'), accounts: () => t('au.pAccounts'), decisions: () => t('au.pDecisions'), tests: () => t('au.pTests'),
  telegram: () => t('tg.title'), system: () => t('au.pSystem'), limits: () => t('au.pLimits') };
function actionWord(a) {
  if (ACTIONS[a]) return ACTIONS[a]();
  const name = String(a || '');
  /* A part that is the same on both: what came from the other server. */
  const part = /^same:(\w+)$/.exec(name);
  if (part && SAME_PARTS[part[1]]) return t('au.samePart', { p: SAME_PARTS[part[1]]() });
  /* "add (both)", "add (from NAME)": of the change history of the Domain list. */
  const m = /^(preview|mirror):(.+)$/.exec(name) || /^()(.+) \((both|from .+)\)$/.exec(name);
  if (!m || !ACTIONS[m[2]]) return name;
  const v = { a: ACTIONS[m[2]]() };
  if (m[1] === 'preview') return t('au.preview', v);
  return m[3] && m[3] !== 'both' ? t('au.from', { ...v, n: ltr(m[3].slice(5)) }) : t('au.both', v);
}
const outcomeWord = (o) => (OUTCOMES[o] ? OUTCOMES[o]() : o);

/* ---- what a row says, in the page's language (1.9.6) ----
 * The rows are written by the server in one English form, and stay as they
 * are; here those forms are read and said as a sentence, with the row's own
 * text on hover. What is not one of them is shown as it was written. */
const AT = '(\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d)';
const LOG_QUERY = new RegExp(`^(?:(ip|domain|rows|slice|user) )?ip=(\\S+) domain=(\\S+) from=${AT} to=${AT}`
  + ' kind=(\\w+) side=(\\w+)( failed-only)?( without a name)?( with archive)?(?:, rows from (\\d+))?$');
const LOG_COMPLAINT = new RegExp(`^complaint ip=(\\S+) at=${AT} \\+-(\\d+) min(?: site=(\\S+))?$`);

/** A search of the activity log, or '' if it is none. */
function querySaid(text) {
  /* Of one user: it has the addresses, and not the name. */
  text = text.replace(/one user's addresses=(\S+)(?: and \d+ more)?(?: ip=\*)?/, 'ip=$1');
  let m = LOG_COMPLAINT.exec(text);
  if (m) {
    return t('aq.complaint', { i: ltr(m[1]), t: ltr(m[2]), m: num(m[3]) }) + (m[4] ? LIST_COMMA() + ltr(m[4]) : '');
  }
  m = LOG_QUERY.exec(text);
  if (!m) return '';
  const [, , ip, name, from, to, kind, side, failed, noName, archive, row] = m;
  const i = ip !== '*' ? ltr(ip) : '', n = name !== '*' ? ltr(name) : '';
  const only = { dns: () => t('aq.dns'), conn: () => t('aq.conn') }[kind];
  const by = { ours: () => t('aq.ours'), upstream: () => t('aq.upstream') }[side];
  return [i && n ? t('aq.both', { i, n }) : i ? t('aq.ip', { i }) : n ? t('aq.name', { n }) : t('aq.all'),
    t('aq.range', { a: ltr(from), b: ltr(to.slice(0, 10) === from.slice(0, 10) ? to.slice(11) : to) }),
    only && only(), by && by(), failed && t('aq.failed'), noName && t('aq.noName'), archive && t('aq.archive'),
    row && t('aq.from', { n: num(row) })].filter(Boolean).join(LIST_COMMA());
}

const AUDIT_NAMES = { on: (v) => t('as.nm.on', v), viewers: (v) => t('as.nm.viewers', v), first: (v) => t('as.nm.first', v) };
const A_ROLE = '(admin|viewer|support|logs)', AGAIN = "; the user's sessions have ended$";
const roleWord = (w) => t({ admin: 'us.admin', support: 'us.support', viewer: 'us.viewer', logs: 'us.logs' }[w]);
const ROLE_WORDS = { operator: () => t('as.operator'), support: () => t('as.support'), viewer: () => t('as.viewer'), logs: () => t('as.logs') };
/** [the server's form, what it says]; the first that fits counts. */
const AUDIT_SAYS = [
  [/^(operator|viewer|support|logs)$/, (m) => ROLE_WORDS[m[1]]()],
  [/^read-only account$/, () => t('as.viewer')],
  [/^logs account$/, () => t('as.logs')],
  [/^support account$/, () => t('as.support')],
  [/^support may (not )?export$/, (m) => (m[1] ? t('as.noExport') : t('as.mayExport'))],
  [/^the CSV is switched off for support$/, () => t('as.exportOff')],
  [/^today$/, () => t('as.today')],
  [/^today's busiest addresses and names, and the newest rows$/, () => t('as.now')],
  [/^viewer account: the read-only account does not see the activity log$/, () => t('as.noLogs')],
  [/^logs account: only the operator changes how the log is kept$/, () => t('as.opOnly')],
  [/^too many failed attempts( for this account| for this name)?/, (m) => (m[1] === ' for this account' ? t('as.lockAccount')
    : m[1] ? t('as.lockName') : t('as.lock'))],
  [/^type '(.+)' exactly to confirm$/, (m) => t('as.type', { w: ltr(m[1]) })],
  [/^(?:on|viewers|first): (?:yes|no)(?:, (?:on|viewers|first): (?:yes|no))*$/, (m) => m[0].split(', ').map((x) => {
    const [what, v] = x.split(': ');
    return AUDIT_NAMES[what]({ v: v === 'yes' ? t('word.yes') : t('word.no') });
  }).join(LIST_COMMA())],
  [/^with the stored names$/, () => t('as.nm.forgot')],
  [new RegExp(`^new user, role ${A_ROLE}$`), (m) => t('as.newUser', { r: roleWord(m[1]) })],
  [new RegExp(`^role ${A_ROLE} -> ${A_ROLE}(, a new password)?${AGAIN}`), (m) => [t('as.roleNow', { a: roleWord(m[1]), b: roleWord(m[2]) }),
    m[3] && t('as.newPass'), t('as.sessions')].filter(Boolean).join(LIST_COMMA())],
  [new RegExp(`^removed \\(role ${A_ROLE}\\)${AGAIN}`), (m) => t('as.userGone', { r: roleWord(m[1]) })],
  [new RegExp(`^a new password${AGAIN}`), () => t('as.newPass') + LIST_COMMA() + t('as.sessions')],
  [/^how the activity log is kept: (.+)$/, (m) => t('as.keep', { w: ltr(m[1]) })],
  [/^The dashboard is being updated\. Try again in a minute\.$/, () => t('as.updating')],
  [/^unknown user name$/, () => t('as.noUser')],
  [/^(?:search |CSV export )(.*)$/, (m) => querySaid(m[1])],
  [/^archived day (\S+) downloaded \((\d+) bytes\)$/, (m) => t('as.download', { d: ltr(m[1]), s: bytes(+m[2]) })],
  [/^the whole file, (\d+) bytes, sha256 \w+$/, (m) => t('as.wholeFile', { s: bytes(+m[1]) })],
  /* What nobody had to be told of, and what restarted nothing, is one sentence more. */
  [/^group (\S+) renamed to (\S+?)(?: \| The active names did not change: nothing was restarted\.)?$/, (m) => t('as.renamed', { a: ltr(m[1]), b: ltr(m[2]) })],
  [/^group (\S+) merged into (\S+?)(?: \| The active names did not change: nothing was restarted\.)?$/, (m) => t('as.merged', { a: ltr(m[1]), b: ltr(m[2]) })],
  [/^undone: (\S+) by ([^|]+?)(?: \| The active names did not change: nothing was restarted\.)?$/, (m) => t('as.undone', { a: actionWord(m[1]), u: ltr(m[2]) })],
  [/^active names: (\d+)$/, (m) => t('as.names', { n: num(m[1]) })],
  [/^(\d+) bytes$/, (m) => bytes(+m[1])],
  [/^no archived file for this day$/, () => t('as.noDay')],
  [/^the notice that days recorded before /, () => t('as.notice')],
  [/^from (\d\S*)$/, (m) => t('as.from', { v: ltr(m[1]) })],
  [/^latest (\d\S*)$/, (m) => t('as.latest', { v: ltr(m[1]) })],
  [/^version (\d\S*)$/, (m) => t('as.version', { v: ltr(m[1]) })],
  [/^on trial until it is confirmed$/, () => t('as.trial')],
  [/^not confirmed in time$/, () => t('as.notInTime')],
  [/^(\d+) of (\d+) answered$/, (m) => t('as.answered', { n: num(m[1]), s: num(m[2]) })],
  [/^every (\d+) s: (.*)$/, (m) => t('as.every', { n: num(m[1]) }) + (m[2] === 'no target' ? t('as.noTarget')
    : m[2].split(', ').map((x) => ltr(x.replace(/ \(off\)$/, '')) + (x.endsWith(' (off)') ? ` (${t('ov.off')})` : '')).join(LIST_COMMA()))],
  [/^the activity log is on: /, () => t('as.recordOn')],
  [/^the activity log is off: /, () => t('as.recordOff')],
  [/^offer to pair made, valid for (\d+) minutes/, (m) => t('as.offer', { n: num(m[1]) })],
  [/^offer to pair withdrawn$/, () => t('as.offerGone')],
  [/^paired with (.+) \(([^,]+), ([^,]+), version ([^)]+)\) over (https?); /, (m) => t('as.paired',
    { n: ltr(m[1]), h: ltr(`${m[2]}, ${m[3]}`), v: ltr(m[4]), s: ltr(m[5]) })],
  [/^pairing removed; /, () => t('as.unpaired')],
  [/^told (.+) that this dashboard now answers on (https?) port (\d+)$/, (m) => t('as.told', { n: ltr(m[1]), s: ltr(m[2]), p: ltr(m[3]) })],
  [/^(.+) now answers on (https?) port (\d+); the pairing is kept$/, (m) => t('as.moved', { n: ltr(m[1]), s: ltr(m[2]), p: ltr(m[3]) })],
  [/^by (.+) on ([^:]+)$/, (m) => t('as.byOn', { u: ltr(m[1]), n: ltr(m[2]) })],
  [/^(.+) made its list identical to this server's, at the request of ([^;]+)/, (m) => t('as.madeSame', { n: ltr(m[1]), u: ltr(m[2]) })],
  [/^allow ([^\s].*)$/, (m, a) => (a.action === 'firewall' ? t('as.fwAllow', { w: ltr(m[1]) }) : '')],
  [/^remove (.+)$/, (m, a) => (a.action === 'firewall' ? t('as.fwRemove', { w: ltr(m[1]) }) : '')],
];

/** The sentence for `text`, the target or the detail of the row `a`; '' if
 *  it is not one of the server's own forms. */
function auditSaid(text, a) {
  const s = String(text || '');
  const m = /^CSV export .*?: (?:started|(\d+) rows( \(stopped at the limit\))?( \((?:cancelled|stopped by an error: .*?)\))?( \(.*\))?)$/.exec(s);
  if (m) {
    return m[1] === undefined ? t('as.csvStarted') : t('as.csvRows', { n: num(m[1]) })
      + (m[2] ? LIST_COMMA() + t('as.csvLimit') : '') + (!m[3] ? '' : LIST_COMMA() + (m[3] === ' (cancelled)' ? t('as.csvCancelled') : t('as.csvError')))
      + (m[4] ? LIST_COMMA() + t('as.csvNote') : '');
  }
  const q = querySaid(s);
  if (q) return q;
  for (const [form, say] of AUDIT_SAYS) {
    const got = form.exec(s);
    const said = got && say(got, a);
    if (said) return said;
  }
  return '';
}

/** The two cells of a row that say what was done. A search says the same in
 *  both: once is enough, and both texts are on hover. */
function auditCells(a) {
  const target = a.target || '', detail = a.detail || '';
  /* A refusal in the server's fixed words comes in both languages. */
  const said = auditSaid(target, a), more = auditSaid(detail, a) || (LANG === 'fa' && a.detail_fa) || '';
  const twice = said && detail === `search ${target}`;
  return [`<td class="${said ? 'wrap phrase' : 'name'}" title="${esc(target)}">${esc(said || target)}${auditAgain(a)}</td>`,
    twice ? '<td class="wrap"></td>' : `<td class="wrap${more ? ' phrase' : ''}" title="${esc(detail)}">${esc(more || detail.slice(0, 200))}</td>`];
}

/** Who did it, where that is not a user of the dashboard. */
function actorWord(who) {
  const peer = /^peer:(.+)$/.exec(who || '');
  if (peer) return peer[1] === '?' ? t('as.peerUnknown') : t('as.peer', { n: ltr(peer[1]) });
  return who === 'dashboard' ? t('as.itself') : who === 'cli/root' ? t('as.cli') : who;
}

/** A search in the audit log, asked again just as it was: the same time, the
 *  same filters, the same window. */
function auditAgain(a) {
  if (!SEES_LOGS || !/^logs:(search|export)$/.test(a.action || '')) return '';
  const again = (href) => ` <a class="link lg-xlink" href="${esc(href)}">${t('audit.again')}</a>`;
  const c = LOG_COMPLAINT.exec(a.target || '');
  if (c) return again(complaintHref(c[1], c[2], { ...(c[4] ? { site: c[4] } : {}), w: c[3] * 60 }));
  const m = LOG_QUERY.exec(a.target || '');
  if (!m || m[9]) return '';            // rows without a name are found from a profile only
  const [, view, ip, name, from, to, kind, side, failed] = m;
  const f = { ...(kind !== 'all' ? { kind } : {}), ...(side !== 'all' ? { side } : {}), ...(failed ? { failed: 1 } : {}) };
  if (ip !== '*') return again(name !== '*' ? logsFind('q', `${ip} ${name}`, from, to, f) : logsFind('ip', ip, from, to, f));
  if (name !== '*' && view !== 'slice') return again(logsFind('domain', name, from, to, f));
  return again(logsFind('q', `${from} – ${to}` + (name !== '*' ? ` ${name}` : ''), from, to, f));
}

function renderAudit() {
  if (!AUDIT) return;
  if (!AUDIT.history_enabled) {
    $('auBody').innerHTML = emptyRow(6, t('audit.historyOff'));
    return;
  }
  const rows = AUDIT.entries || [];
  $('auBody').innerHTML = rows.length ? rows.map((a) => {
    const cls = ['applied', 'ok', 'kept', 'ran', 'True'].includes(a.outcome) ? 'ok'
      : ['started', 'undone', 'dismissed', 'superseded', 'None'].includes(a.outcome) ? '' : a.outcome === 'refused' ? 'warn' : 'bad';
    const [target, detail] = auditCells(a);
    return `<tr>
      ${timeCell(a.ts, {})}
      <td title="${esc(a.actor)}">${esc(actorWord(a.actor))}${a.actor_ip ? ' <span class="dim">' + esc(a.actor_ip) + '</span>' : ''}</td>
      <td class="phrase" title="${esc(a.action)}">${esc(actionWord(a.action))}</td>
      ${target}
      <td><span class="tag ${cls}" title="${esc(a.outcome)}">${esc(outcomeWord(a.outcome))}</span></td>
      ${detail}
    </tr>`;
  }).join('') : emptyRow(6, t('audit.none'));
  $('auMeta').textContent = t('audit.count', { n: num(rows.length) });
}
$('auReload').addEventListener('click', () => loadAudit());
['auAction', 'auWho'].forEach((id) =>
  $(id).addEventListener('keydown', (e) => { if (e.key === 'Enter') loadAudit(); }));

async function loadRegistry(asked) {
  const key = LAST_ASKED.reg = asked || `&contains=${encodeURIComponent($('regFilter').value.trim())}` +
    `&upstream_only=${$('regUpstream').checked}`;
  await readList('reg', { key, path: '/api/registry?limit=400' + key,
    state: (kind, text) => { REGISTRY = null; $('regBody').innerHTML = emptyRow(5, text, kind); },
    show: (d) => { REGISTRY = d; renderRegistry(); } });
}

function renderRegistry() {
  if (!REGISTRY) return;
  if (!REGISTRY.history_enabled) {
    $('regBody').innerHTML = emptyRow(5, t('audit.historyOff'));
    return;
  }
  const rows = REGISTRY.domains || [];
  $('regBody').innerHTML = rows.length ? rows.map((r) => `<tr>
    <td class="name">${nameCell(r.name)}</td>
    <td class="phone-label">${t('col.firstSeen')}</td>${timeCell(r.first_seen)}
    ${timeCell(r.last_seen)}
    <td class="num">${num(r.times_seen)}</td>
    <td>${r.matched_suffix
      ? '<span class="tag ok">' + esc(r.matched_suffix) + '</span>'
      : '<span class="dim">—</span>'}</td>
  </tr>`).join('') : emptyRow(5, t('reg.none'));
}
$('regReload').addEventListener('click', () => loadRegistry());
let regTimer = null;
$('regFilter').addEventListener('input', () => { clearTimeout(regTimer);
  regTimer = setTimeout(() => loadRegistry(), 300); });
$('regUpstream').addEventListener('change', () => loadRegistry());

/* ================= probe ================= */
let PROBE = null;

$('probeBtn').addEventListener('click', runProbe);

async function runProbe() {
  const name = $('addDomain').value.trim();
  if (!name) return;
  if (!PROBE_ENABLED) {
    $('probeBox').innerHTML = `<div class="alert info">${t('probe.disabled')}</div>`;
    return;
  }
  $('probeBox').innerHTML = stateHtml('loading', t('probe.running'));
  const current = asking('probe');
  PROBE = null;
  try {
    const got = await api('/api/probe', { method: 'POST', body: { domain: name } });
    if (!current()) return;
    PROBE = got;
    renderProbe();
  } catch (e) { if (current()) $('probeBox').innerHTML = `<div class="alert error">${esc(e.message)}</div>`; }
}

function renderProbe() {
  if (!PROBE) return;
  const p = PROBE;
  const cls = p.proxyable === true ? 'ok' : p.proxyable === false ? 'error' : 'warn';
  const parts = [`<div class="alert ${cls}"><strong>${esc(msg(p.verdict))}</strong>`];
  if (p.recommendation) parts.push(`<div>${esc(msg(p.recommendation))}</div>`);
  parts.push('</div>');

  if (p.already_listed) {
    parts.push(`<div class="alert info">${esc(
      t('probe.alreadyListed', { s: p.matched_suffix }))}</div>`);
  }
  const r = p.resolve || {};
  const tls = p.tls || {}, http = p.http || {};
  const openPorts = (p.ports || []).filter((x) => x.open).map((x) => x.port);
  parts.push('<dl class="kv">' +
    `<dt>${t('probe.resolved')}</dt><dd>${esc((r.addresses || []).map(ltr).join(LIST_COMMA()) || '—')}</dd>` +
    `<dt>${t('probe.tls')}</dt><dd>${tls.ok ? '✓ ' + esc(tls.protocol || '')
      : '✗ ' + esc(tls.error || '')}</dd>` +
    `<dt>${t('probe.http')}</dt><dd>${http.ok ? '✓ ' + (http.status || '')
      : '✗ ' + esc(http.error || '')}</dd>` +
    `<dt>${t('probe.otherPorts')}</dt><dd>${openPorts.length
      ? esc(openPorts.join(', ')) : t('probe.none')}</dd>` +
    '</dl>');
  if ((p.reasons || []).length) {
    parts.push('<ul class="reasons">' +
      p.reasons.map((x) => `<li>${esc(msg(x))}</li>`).join('') + '</ul>');
  }
  $('probeBox').innerHTML = parts.join('');
}

/* ================= re-render on language change ================= */
function redrawAll() {
  redrawFeed();
  renderClientRows(LAST_CLIENT_ROWS);
  renderUnproxied(LAST_GREPQ);
  renderAllowIssues(ALLOW);
  renderChanges();
  renderPlan(LAST_PLAN, true);
  renderLookup(LAST_LOOKUP);
  renderPeer(LAST_PEER);
  drawProbeOfPeer(LAST_PROBE);
  renderBackups();
  drawBackup();
  if (!PW_FAILED) renderPortwatch(LAST_PW);
  renderStatus(LAST_STATUS);
  renderTraffic();
  renderEvents();
  renderAudit();
  renderRegistry();
  renderProbe();
  Object.keys(READ).forEach(drawRead);
  applyRole();
  const hint = $('dbgPermitHint');
  if (hint.dataset.msgEn) {
    hint.textContent = LANG === 'fa' ? hint.dataset.msgFa : hint.dataset.msgEn;
  }
}

/* ================= boot ================= */
/* What ••• stands for, where the read-only account meets it (1.9.2). */
if (READONLY) {
  ['tab-settings', 'tab-health', 'tab-events', 'tab-audit'].forEach((id) => {
    $(id).insertAdjacentHTML('afterbegin', `<p class="hint ro-hint" data-i18n="ro.hidden">${t('ro.hidden')}</p>`);
  });
}
applyLang();
watchDay();
connectSSE();
/* The watch belongs to the session, so it outlives a reload of the page. */
api('/api/watch').then(async (d) => {
  if (!d.client_ip || $('dbgClient').value) return;
  if (watchedUser()) {
    await STATUS_AT_OPEN;
    if (whoFirst() && !$('dbgClient').value) { dbgAsk(watchedUser()); return; }
  }
  $('dbgClient').value = d.client_ip;
  dbgLoad(d.client_ip);
}).catch(() => {});
/* It also says whether a Settings change waits to be kept or undone: only
   then does settings.js load the Settings before their tab is opened, for the
   banner. A promise, because its answer may come before that script runs. */
const STATUS_AT_OPEN = api('/api/status').catch(() => null);
STATUS_AT_OPEN.then(renderStatus).catch(() => {});
TAB_LOADERS.debug = poll(20000, ['debug'], loadClients);
applyRole();

/* Install to a phone home screen. Only over a secure context, which a service
   worker requires anyway - plain HTTP over an SSH tunnel counts as secure
   because the origin is localhost. */
if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register(
      BASE + '/static/sw.js' + new URL(APP_SRC).search, { scope: BASE + '/' })
      .catch(() => { /* not fatal: the dashboard works without it */ });
  });
}
/* Not before every script is there: an answer may come between two of them,
   and problems.js has a part of what is drawn. */
/* What the admins say of the groups: read when an overview tells of another
   version of it, so also after the page was opened. */
document.addEventListener('sd:overview', () => { if (OV && OV.games && OV.games.said !== SAID.v) loadSaid(); });
document.addEventListener('sd:said', () => { redrawFeed(); announce('feed', []); });
window.addEventListener('DOMContentLoaded', () => {
  if (ALERTS_ENABLED) (bothOn() ? loadOwnEvents : loadEvents)();
  showTab(location.hash.slice(1) || 'overview');
});
