/* The Logs place (1.8.0): the activity log inside the panel.
 *
 * One implementation for the operator's panel and for the logs account's
 * page: everything is inside this function, so it neither needs app.js nor
 * collides with it. Plain JS, no build step; charts are inline SVG.
 *
 * Times come from the server, already in its time zone. Recent searches are
 * kept in this browser only (localStorage), never on the server.
 */
(function () {
  'use strict';
  const B = document.body;
  const ROOT = document.getElementById('tab-logs');
  if (!ROOT) return;
  const CSRF = B.dataset.csrf;
  const BASE = B.dataset.base || '';
  const STANDALONE = B.classList.contains('activity-page');
  const $ = (id) => document.getElementById(id);

  const STR = {
    'lg.recording': ['Recording', 'در حال ثبت'],
    'lg.notRecording': ['Not recording', 'ثبت نمی‌شود'],
    'lg.stopped': ['Stopped at the limit', 'در حد متوقف شد'],
    'lg.starting': ['Starting', 'در حال شروع'],
    'lg.on': ['on %i', 'روی %i'],
    'lg.foundSockets': ['found from the addresses dnsdist answers on: %a', 'از آدرس‌هایی که dnsdist روی آن‌ها جواب می‌دهد پیدا شد: %a'],
    'lg.foundEnv': ['found from SMARTDNS_BIND_IPS: %a', 'از SMARTDNS_BIND_IPS پیدا شد: %a'],
    'lg.foundConfig': ['set by hand in the settings', 'در تنظیمات دستی تعیین شده'],
    'lg.lastAnswer': ['Last answer', 'آخرین جواب'],
    'lg.heartbeat': ['Heartbeat', 'ضربان'],
    'lg.never': ['none yet', 'هنوز هیچ'],
    'lg.ago': ['%s ago', '%s پیش'],
    'lg.today': ['Today', 'امروز'],
    'lg.todayHint': ['All four are of this server\'s day, from 00:00 its time (%z), as “Today” in a search.',
      'هر چهار عدد مال روز همین سرور است، از 00:00 به وقت آن (%z)، مثل «امروز» در جست‌وجو.'],
    'lg.todayEarly': ['Today, counted from %t yesterday', 'امروز، شمرده از %t دیروز'],
    'lg.todayEarlyHint': ['The log counts by half hours of UTC. In this server\'s time zone (%z) such a half hour begins at %t, so today\'s numbers include the minutes from %t to midnight.',
      'لاگ با نیم‌ساعت‌های UTC می‌شمارد. در منطقهٔ زمانی این سرور (%z) چنین نیم‌ساعتی در %t شروع می‌شود، پس عددهای امروز دقیقه‌های %t تا نیمه‌شب را هم دارند.'],
    'lg.todayLog': ['Today since %t, when the log\'s day began', 'امروز از %t، وقتی روز لاگ شروع شد'],
    'lg.todayLogHint': ['Today\'s log file was begun by an older version, which did not count by the hour: these numbers start at midnight UTC, %t in this server\'s time. From tomorrow they are of this server\'s day.',
      'فایل امروز لاگ را نسخهٔ قدیمی‌تری شروع کرده که ساعت‌به‌ساعت نمی‌شمرد: این عددها از نیمه‌شب UTC شروع می‌شوند، %t به وقت این سرور. از فردا مال روز همین سرور‌اند.'],
    'lg.gap': ['Days recorded before this server first ran version 1.9.0 (%d) may miss some rows: until then, a restart of the dashboard overwrote what had been recorded earlier in that hour.',
      'روزهایی که پیش از نخستین اجرای نسخهٔ 1.9.0 روی این سرور (%d) ثبت شده‌اند ممکن است چند ردیف کم داشته باشند: تا آن موقع، راه‌اندازی دوبارهٔ داشبورد آن‌چه را پیش‌تر در همان ساعت ثبت شده بود رونویسی می‌کرد.'],
    'lg.gapOk': ['Got it', 'متوجه شدم'],
    'lg.counting': ['Still being counted: this day was begun by an older version.', 'هنوز در حال شمارش: این روز را نسخهٔ قدیمی‌تر شروع کرده.'],
    'lg.answers': ['DNS answers', 'جواب DNS'],
    'lg.conns': ['proxied connections', 'اتصال از طریق ما'],
    'lg.ips': ['addresses', 'آدرس'],
    'lg.names': ['names', 'نام'],
    'lg.disk': ['Disk', 'دیسک'],
    'lg.ofLimit': ['of %l limit', 'از حد %l'],
    'lg.noLimit': ['no limit', 'بدون حد'],
    'lg.free': ['%f free on the disk', '%f آزاد روی دیسک'],
    'lg.perDay': ['about %s a day', 'حدود %s در روز'],
    'lg.keeps': ['the limit keeps about %n days', 'حد حدود %n روز را نگه می‌دارد'],
    'lg.stopsIn': ['recording stops in about %n days', 'ثبت حدود %n روز دیگر متوقف می‌شود'],
    'lg.allKept': ['all %n days fit', 'همهٔ %n روز جا می‌شوند'],
    'lg.sizes': ['Size per day', 'اندازه در روز'],
    'lg.fast': ['fast search', 'جست‌وجوی سریع'],
    'lg.archived': ['archived', 'بایگانی'],
    'lg.fix': ['Fix:', 'راه‌حل:'],
    'lg.openSettings': ['Open the settings', 'باز کردن تنظیمات'],
    'lg.mode.search': ['Search', 'جست‌وجو'],
    'lg.mode.complaint': ['Check a complaint', 'بررسی یک شکایت'],
    'lg.mode.settings': ['Settings', 'تنظیمات'],
    'lg.q': ['An address, a name, or both. Add a time to check a moment.', 'یک آدرس، یک نام، یا هر دو. با یک زمان، یک لحظه را بررسی کن.'],
    'lg.go': ['Search', 'جست‌وجو'],
    'lg.says.ip': ['Address profile of %v', 'نمای آدرس %v'],
    'lg.says.domain': ['Who used %v', 'چه کسانی از %v استفاده کردند'],
    'lg.says.rows': ['Rows of %v for %w', 'ردیف‌های %v برای %w'],
    'lg.says.slice': ['Everything from %a to %b, every address', 'همه‌چیز از %a تا %b، همهٔ آدرس‌ها'],
    'lg.says.complaint': ['Check a complaint: %v around %a', 'بررسی شکایت: %v حوالی %a'],
    'lg.says.bad': ['Type an address (192.0.2.10), a name (example.com), or both; add 14:20 for a moment.', 'یک آدرس (192.0.2.10)، یک نام (example.com) یا هر دو بنویس؛ برای یک لحظه 14:20 را اضافه کن.'],
    'lg.r.1h': ['Last hour', 'یک ساعت اخیر'],
    'lg.r.today': ['Today', 'امروز'],
    'lg.r.yesterday': ['Yesterday', 'دیروز'],
    'lg.r.7d': ['7 days', '۷ روز'],
    'lg.r.30d': ['30 days', '۳۰ روز'],
    'lg.r.custom': ['From – to', 'از – تا'],
    'lg.f.all': ['All', 'همه'],
    'lg.f.dns': ['DNS answers', 'جواب‌های DNS'],
    'lg.f.conn': ['Connections', 'اتصال‌ها'],
    'lg.f.ours': ['Our address', 'آدرس ما'],
    'lg.f.upstream': ['Upstream', 'بالادستی'],
    'lg.f.failed': ['Failures only', 'فقط خطاها'],
    'lg.recent': ['Recent', 'اخیر'],
    'lg.recentHint': ['Kept in this browser only.', 'فقط در همین مرورگر نگه داشته می‌شود.'],
    'lg.working': ['Searching… %p', 'در حال جست‌وجو… %p'],
    'lg.cancel': ['Cancel', 'لغو'],
    'lg.cancelled': ['Cancelled. What was found until then:', 'لغو شد. آن‌چه تا آن موقع پیدا شد:'],
    'lg.nothing': ['Nothing found in this range.', 'در این بازه چیزی پیدا نشد.'],
    'lg.archivedDays': ['%n of these days are archived: slower to search.', '%n روز از این روزها بایگانی شده‌اند: جست‌وجو کندتر است.'],
    'lg.missingDays': ['Nothing is kept for %n of these days.', 'برای %n روز از این روزها چیزی نگه داشته نشده.'],
    'lg.skipped': ['%n archived days were not read: a name is searched in the archive by reading whole days.', '%n روز بایگانی خوانده نشد: نام در بایگانی با خواندن کل روز جست‌وجو می‌شود.'],
    'lg.readArchive': ['Read them too (slow)', 'آن‌ها را هم بخوان (کند)'],
    'lg.t.dns': ['DNS answers', 'جواب DNS'],
    'lg.t.ours': ['%n with our address', '%n با آدرس ما'],
    'lg.t.conn': ['Connections', 'اتصال'],
    'lg.t.data': ['Data', 'داده'],
    'lg.t.names': ['Names', 'نام'],
    'lg.t.failed': ['Failures', 'خطا'],
    'lg.t.ips': ['Addresses', 'آدرس'],
    'lg.t.oursIps': ['Answered with ours', 'جواب با آدرس ما'],
    'lg.t.upIps': ['Answered upstream', 'جواب بالادستی'],
    'lg.heat': ['When it was active', 'کی فعال بوده'],
    'lg.heatHint': ['Each square is one hour; darker is busier; a red mark means something failed in that hour.', 'هر خانه یک ساعت است؛ تیره‌تر یعنی شلوغ‌تر؛ علامت قرمز یعنی در آن ساعت چیزی ناموفق بوده.'],
    'lg.less': ['less', 'کم'],
    'lg.more': ['more', 'زیاد'],
    'lg.namesOf': ['Names it used', 'نام‌هایی که استفاده کرده'],
    'lg.sites': ['Sites', 'سایت‌ها'],
    'lg.ipsOf': ['Addresses that used it', 'آدرس‌هایی که استفاده کرده‌اند'],
    'lg.timeline': ['Addresses per hour', 'آدرس در هر ساعت'],
    'lg.timelineDay': ['Addresses per day', 'آدرس در هر روز'],
    'lg.subnames': ['Names under it', 'نام‌های زیرمجموعه'],
    'lg.nowIps': ['Busiest addresses today', 'شلوغ‌ترین آدرس‌های امروز'],
    'lg.nowNames': ['Most asked names today', 'پرتکرارترین نام‌های امروز'],
    'lg.nowRows': ['Newest rows', 'تازه‌ترین ردیف‌ها'],
    'lg.nowNone': ['Nothing recorded today yet.', 'امروز هنوز چیزی ثبت نشده.'],
    'lg.topIps': ['Busiest addresses', 'شلوغ‌ترین آدرس‌ها'],
    'lg.topNames': ['Most used names', 'پرکاربردترین نام‌ها'],
    'lg.rows': ['Rows %a–%b of %n, in time order', 'ردیف‌های %a تا %b از %n، به ترتیب زمان'],
    'lg.rowsOf': ['Rows of %v', 'ردیف‌های %v'],
    'lg.prev': ['Earlier', 'قبلی'],
    'lg.next': ['Later', 'بعدی'],
    'lg.csv': ['Export CSV', 'خروجی CSV'],
    'lg.copy': ['Copy this row', 'کپی این ردیف'],
    'lg.watch': ['Watch live', 'تماشای زنده'],
    'lg.checkThis': ['Check a complaint', 'بررسی شکایت'],
    'lg.probe': ['Probe it', 'بسنج'],
    'lg.lookup': ['Look it up', 'جست‌وجوی نام'],
    'lg.addList': ['Add to the list…', 'افزودن به فهرست…'],
    'lg.profile': ['Profile', 'نما'],
    'lg.b.ours': ['through us', 'از طریق ما'],
    'lg.b.upstream': ['upstream', 'بالادستی'],
    'lg.b.both': ['both', 'هر دو'],
    'lg.b.conn': ['connections', 'اتصال'],
    'lg.c.ip': ['Address', 'آدرس'],
    'lg.c.when': ['About when', 'حدوداً کی'],
    'lg.c.now': ['now', 'الان'],
    'lg.c.m30': ['30 min ago', '۳۰ دقیقه پیش'],
    'lg.c.h1': ['1 hour ago', '۱ ساعت پیش'],
    'lg.c.window': ['Look', 'بازه'],
    'lg.c.w': ['±%n min', '±%n دقیقه'],
    'lg.c.site': ['Site (if known)', 'سایت (اگر معلوم است)'],
    'lg.c.go': ['Check', 'بررسی'],
    'lg.c.intro': ['A user says something did not work. Give their address and roughly when; the log says what their device asked, how it was answered, and what failed.', 'کاربری می‌گوید چیزی کار نکرد. آدرسش و زمان تقریبی را بده؛ لاگ می‌گوید دستگاهش چه پرسید، چه جوابی گرفت و چه چیزی ناموفق بود.'],
    'lg.c.found': ['What the log says', 'آن‌چه لاگ می‌گوید'],
    'lg.c.strip': ['%a to %b · each mark is a DNS answer or a connection', '%a تا %b · هر علامت یک جواب DNS یا یک اتصال است'],
    'lg.c.reported': ['reported', 'گزارش‌شده'],
    'lg.c.lane.dns': ['DNS', 'DNS'],
    'lg.c.lane.conn': ['Conn.', 'اتصال'],
    'lg.c.lastBefore': ['Last seen before: %t', 'آخرین بار پیش از آن: %t'],
    'lg.c.firstAfter': ['First seen after: %t', 'اولین بار پس از آن: %t'],
    'lg.c.notToday': ['Not seen at all within 12 hours of it.', 'در ۱۲ ساعت اطراف آن اصلاً دیده نشده.'],
    'lg.c.legend.ours': ['answered with our address', 'جواب با آدرس ما'],
    'lg.c.legend.up': ['answered upstream', 'جواب بالادستی'],
    'lg.c.legend.ok': ['connection through us', 'اتصال از طریق ما'],
    'lg.c.legend.bad': ['failed', 'ناموفق'],
    'lg.s.recording': ['Recording', 'ثبت'],
    'lg.s.switchOn': ['Switch on', 'روشن کن'],
    'lg.s.switchOff': ['Switch off…', 'خاموش کن…'],
    'lg.s.onHint': ['It first opens the network capture once, the way the recorder will; if that fails it says why and changes nothing.', 'اول یک بار ضبط شبکه را همان‌طور که ضبط‌کننده باز می‌کند باز می‌کند؛ اگر نشد می‌گوید چرا و چیزی را عوض نمی‌کند.'],
    'lg.s.offHint': ['Nothing new is recorded; what is kept stays until it is older than the days kept.', 'چیز تازه‌ای ثبت نمی‌شود؛ آن‌چه هست تا وقتی از روزهای نگه‌داری قدیمی‌تر شود می‌ماند.'],
    'lg.s.iface': ['Network interface', 'رابط شبکه'],
    'lg.s.ifaceAuto': ['Found by itself: %i', 'خودش پیدا کرد: %i'],
    'lg.s.ifaceHint': ['Leave empty to find it from the addresses dnsdist answers on.', 'خالی بگذار تا از آدرس‌هایی که dnsdist روی آن‌ها جواب می‌دهد پیدا شود.'],
    'lg.s.keeping': ['How much is kept', 'چقدر نگه داشته شود'],
    'lg.s.hot': ['Fast-search days', 'روزهای جست‌وجوی سریع'],
    'lg.s.hotHint': ['Fast-search days: an address is found in under a second; a name that thousands use can take about 10 s a day. Archived days are about half the size and slower: an address about 0.1 s a day, a rare name under a second, a name thousands use about half a minute a day.', 'روزهای جست‌وجوی سریع: یک آدرس در کمتر از یک ثانیه پیدا می‌شود؛ نامی که هزاران نفر به کار می‌برند حدود ۱۰ ثانیه برای هر روز طول می‌کشد. روزهای بایگانی‌شده حدود نصف اندازه‌اند و کندتر: یک آدرس حدود ۰٫۱ ثانیه برای هر روز، یک نام کم‌کاربرد کمتر از یک ثانیه، و نامی که هزاران نفر به کار می‌برند حدود نیم دقیقه برای هر روز.'],
    'lg.s.keep': ['Days kept in all', 'کل روزهای نگه‌داری'],
    'lg.s.limit': ['Disk limit', 'حد دیسک'],
    'lg.s.gb': ['GB', 'گیگابایت'],
    'lg.s.and': ['and', 'و'],
    'lg.s.share': ['% of the disk', '٪ از دیسک'],
    'lg.s.limitIs': ['the smaller one: %l on this disk of %d. 0 means no limit.', 'کوچک‌ترشان: %l روی این دیسک %d. ۰ یعنی بدون حد.'],
    'lg.s.atLimit': ['At the limit', 'وقتی به حد رسید'],
    'lg.s.delete': ['Delete the oldest archived days', 'قدیمی‌ترین روزهای بایگانی پاک شوند'],
    'lg.s.stop': ['Stop recording and alert', 'ثبت متوقف شود و هشدار بدهد'],
    'lg.s.never': ['Fast-search days are never deleted to make room. If only they are left, recording stops with a critical alert.', 'روزهای جست‌وجوی سریع هیچ‌وقت برای جا باز کردن پاک نمی‌شوند. اگر فقط آن‌ها مانده باشند، ثبت با هشدار بحرانی متوقف می‌شود.'],
    'lg.s.preview': ['With these settings', 'با این تنظیمات'],
    'lg.s.keepAbout': ['you keep about %n days, about %s at today\'s rate (%r a day).', 'حدود %n روز نگه داشته می‌شود، حدود %s با آهنگ امروز (%r در روز).'],
    'lg.s.noRate': ['nothing is recorded yet, so the size is not known.', 'هنوز چیزی ثبت نشده، پس اندازه معلوم نیست.'],
    'lg.s.delNow': ['%n days would be deleted now (%s): %d.', '%n روز همین حالا پاک می‌شود (%s): %d.'],
    'lg.s.delNone': ['Nothing would be deleted now.', 'همین حالا چیزی پاک نمی‌شود.'],
    'lg.s.archNow': ['%n fast days would be archived now.', '%n روز سریع همین حالا بایگانی می‌شود.'],
    'lg.s.stops': ['Recording would stop in about %n days.', 'ثبت حدود %n روز دیگر متوقف می‌شود.'],
    'lg.s.fastBig': ['The fast-search days alone (about %s) do not fit under the limit.', 'روزهای جست‌وجوی سریع به‌تنهایی (حدود %s) زیر حد جا نمی‌شوند.'],
    'lg.s.save': ['Save', 'ذخیره'],
    'lg.s.saving': ['Saving…', 'در حال ذخیره…'],
    'lg.s.testing': ['Testing the network capture…', 'در حال آزمایش ضبط شبکه…'],
    'lg.s.restarting': ['Saved. The dashboard restarts to use it; this page follows in a few seconds.',
      'ذخیره شد. داشبورد برای اعمالش دوباره راه می‌افتد؛ این صفحه چند ثانیه بعد به‌روز می‌شود.'],
    'lg.s.switchOffNow': ['Switch recording off', 'خاموش کردن ثبت'],
    'lg.s.typeName': ['Type %s to confirm', 'برای تأیید %s را تایپ کن'],
    'lg.s.days': ['Days kept', 'روزهای نگه‌داری‌شده'],
    'lg.s.daysHint': ['An archived day is one gzip file of tab-separated text; zcat reads it anywhere. Every download is recorded.', 'هر روز بایگانی یک فایل gzip از متن جداشده با tab است؛ zcat همه‌جا آن را می‌خواند. هر دانلود ثبت می‌شود.'],
    'lg.s.download': ['Download', 'دانلود'],
    'col.day': ['Day', 'روز'],
    'col.kind': ['Kept as', 'نوع'],
    'col.size': ['Size', 'اندازه'],
    'col.when': ['When', 'زمان'],
    'col.ip': ['Address', 'آدرس'],
    'col.name': ['Name', 'نام'],
    'col.what': ['What', 'چه'],
    'col.n': ['Times', 'دفعات'],
    'col.answers': ['Answers', 'جواب'],
    'col.conns': ['Conn.', 'اتصال'],
    'col.data': ['Data', 'داده'],
    'col.first': ['First', 'اولین'],
    'col.last': ['Last', 'آخرین'],
    'col.how': ['Answered', 'جواب'],
    'col.failed': ['Failed', 'خطا'],
    'col.hours': ['Hours', 'ساعت'],
    'k.dns': ['DNS %t', 'DNS %t'],
    'k.conn': ['connection', 'اتصال'],
    'k.bytes': ['↓%d ↑%u in %s s', '↓%d ↑%u در %s ثانیه'],
    'k.failed': ['failed: %r', 'ناموفق: %r'],
    'k.ended': ['A day recorded before version 1.9.2: the time is when the connection ended.', 'روزی که پیش از نسخهٔ 1.9.2 ثبت شده: زمان، پایان اتصال است.'],
    'k.endedShort': ['ended', 'پایان'],
    'lg.c.ended': ['On days recorded before version 1.9.2 a connection\'s time is when it ended: connections that ended up to %h hours after this window were read, and those that began in it are shown.',
      'در روزهایی که پیش از نسخهٔ 1.9.2 ثبت شده‌اند زمان یک اتصال، پایان آن است: اتصال‌هایی که تا %h ساعت پس از این بازه تمام شده‌اند خوانده شدند و آن‌هایی که در آن شروع شده‌اند نشان داده می‌شوند.'],
    'lg.lost': ['Lost', 'از دست رفته'],
    'lg.lostVal': ['%k answers dropped by the kernel, %m rows over memory, %l late (since the recorder started)',
      '%k جواب را کرنل دور ریخت، %m ردیف بیش از حافظه، %l دیررس (از شروع ضبط‌کننده)'],
    'act.theme': ['Light or dark', 'روشن یا تیره'],
    'act.signout': ['Sign out', 'خروج'],
    'act.title': ['Logs', 'لاگ‌ها'],
  };

  let LANG = localStorage.getItem('sd_lang') || B.dataset.lang || 'fa';
  let H = null;          // the header
  let MODE = 'search';
  let RANGE = 'today';
  let FILTERS = { kind: 'all', side: 'all', failed: false };
  let LAST = null;       // { req, res }
  let JOB = null;
  let SET = null;        // the settings, for the operator
  let PREVIEW = null;
  let PICKED = null;     // a name picked in a profile: its rows

  function t(key, vars) {
    const row = STR[key];
    let s = row ? (LANG === 'fa' ? row[1] : row[0]) : key;
    for (const k in vars || {}) {
      const v = vars[k];
      s = s.split('%' + k).join(typeof v === 'number' ? num(v) : v);
    }
    return s;
  }
  const msg = (m) => (m == null ? '' : typeof m === 'string' ? m : (m[LANG] || m.en || ''));
  const num = (n) => Number(n).toLocaleString(LANG === 'fa' ? 'fa-IR' : 'en-US');
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  /* A number and its unit in Persian text: without this the unit comes first. */
  const ltr = (s) => (LANG === 'fa' ? `\u2066${s}\u2069` : s);
  function size(n) {
    if (n == null) return '–';
    const u = [[1 << 30, 'GB'], [1 << 20, 'MB'], [1 << 10, 'KB']];
    for (const [d, s] of u) {
      if (n >= d) return ltr(`${num(Math.round(n / d * 10) / 10)} ${s}`);
    }
    return ltr(`${num(n)} B`);
  }
  function short(n) {
    if (n >= 1e6) return num(Math.round(n / 1e5) / 10) + (LANG === 'fa' ? ' م' : ' M');
    if (n >= 1e4) return num(Math.round(n / 1e3)) + (LANG === 'fa' ? ' ه' : ' k');
    return num(n);
  }
  function span(s) {
    s = Math.max(0, Math.round(s));
    if (s < 90) return LANG === 'fa' ? `${num(s)} ثانیه` : `${s} s`;
    if (s < 5400) return LANG === 'fa' ? `${num(Math.round(s / 60))} دقیقه` : `${Math.round(s / 60)} min`;
    if (s < 172800) return LANG === 'fa' ? `${num(Math.round(s / 3600))} ساعت` : `${Math.round(s / 3600)} h`;
    return LANG === 'fa' ? `${num(Math.round(s / 86400))} روز` : `${Math.round(s / 86400)} days`;
  }
  const mono = (s) => `<span class="mono" dir="ltr">${esc(s)}</span>`;

  async function api(path, opts) {
    const o = Object.assign({ headers: {} }, opts || {});
    if (o.body !== undefined && typeof o.body !== 'string') {
      o.body = JSON.stringify(o.body);
      o.headers['Content-Type'] = 'application/json';
    }
    if (o.method && o.method !== 'GET') o.headers['X-CSRF-Token'] = CSRF;
    const r = await fetch(BASE + path, Object.assign({ credentials: 'same-origin' }, o));
    if (r.status === 401) { location.href = BASE + '/login'; throw new Error('signed out'); }
    if (!r.ok) {
      let d = null;
      try { d = (await r.json()).detail; } catch (e) { /* not JSON */ }
      throw new Error(msg(d) || `HTTP ${r.status}`);
    }
    return opts && opts.raw ? r : r.json();
  }

  /* ================= what the box means ================= */
  const V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const V6 = /^[0-9a-f]*:[0-9a-f:.]*$/i;
  const NAME = /^(\*\.|\.)?([a-z0-9_-]+\.)+[a-z][a-z0-9-]*\.?$/i;
  const HHMM = /^([01]?\d|2[0-3])[:.]([0-5]\d)$/;
  const DAY = /^\d{4}-\d{2}-\d{2}$/;
  const pad = (n) => String(n).padStart(2, '0');

  /** Read the box. `now` is the server's local time, "YYYY-MM-DDTHH:MM". */
  function parse(text, now) {
    const out = { ip: '', domain: '', times: [], day: '', yesterday: false, bad: [] };
    const words = String(text || '').trim().replace(/[،,]+/g, ' ').split(/\s+/).filter(Boolean);
    for (let w of words) {
      const low = w.toLowerCase();
      if (low === 'yesterday' || low === 'دیروز') { out.yesterday = true; continue; }
      if (low === 'today' || low === 'امروز') continue;
      const range = w.match(/^(\d{1,2}[:.]\d{2})[-–](\d{1,2}[:.]\d{2})$/);
      if (range) { out.times.push(range[1], range[2]); continue; }
      if (DAY.test(w)) { out.day = w; continue; }
      if (HHMM.test(w)) { out.times.push(w); continue; }
      if (w === '-' || w === '–' || w === 'to' || w === 'تا') continue;
      if (V4.test(w) || (V6.test(w) && w.includes(':') && w.length > 2)) {
        if (!out.ip) { out.ip = w.toLowerCase(); continue; }
      }
      if (NAME.test(w) && !out.domain) { out.domain = low.replace(/^\*?\./, '').replace(/\.$/, ''); continue; }
      out.bad.push(w);
    }
    const day = out.day || (now ? now.slice(0, 10) : '');
    const at = (hm) => {
      const m = hm.match(/^(\d{1,2})[:.](\d{2})$/);
      let d = day;
      if (out.yesterday && !out.day && now) {
        const x = new Date(now.slice(0, 10) + 'T12:00:00Z');
        x.setUTCDate(x.getUTCDate() - 1);
        d = x.toISOString().slice(0, 10);
      }
      return `${d}T${pad(+m[1])}:${m[2]}`;
    };
    let q;
    if (out.bad.length || (!out.ip && !out.domain && !out.times.length)) {
      q = { view: null, bad: out.bad };
    } else if (out.ip && out.times.length) {
      q = { view: 'complaint', ip: out.ip, site: out.domain, at: at(out.times[0]) };
    } else if (out.times.length >= 2) {
      q = { view: 'slice', domain: out.domain, range: 'custom', from: at(out.times[0]), to: at(out.times[1]) };
    } else if (out.times.length === 1) {
      // A moment, every address: a quarter of an hour on each side.
      const c = new Date(at(out.times[0]) + ':00Z');
      const f = new Date(c.getTime() - 15 * 60000).toISOString().slice(0, 16);
      const tt = new Date(c.getTime() + 15 * 60000).toISOString().slice(0, 16);
      q = { view: 'slice', domain: out.domain, range: 'custom', from: f, to: tt };
    } else if (out.ip && out.domain) {
      q = { view: 'rows', ip: out.ip, domain: out.domain };
    } else if (out.ip) {
      q = { view: 'ip', ip: out.ip };
    } else {
      q = { view: 'domain', domain: out.domain };
    }
    if (out.day && !out.times.length && q.view) {
      q.range = 'custom';
      q.from = `${out.day}T00:00`;
      const x = new Date(out.day + 'T12:00:00Z');
      x.setUTCDate(x.getUTCDate() + 1);
      q.to = `${x.toISOString().slice(0, 10)}T00:00`;
    } else if (out.yesterday && !out.times.length && q.view) {
      q.range = 'yesterday';
    }
    return q;
  }

  function says(q) {
    if (!q || !q.view) return t('lg.says.bad');
    const v = (s) => `<b>${mono(s)}</b>`;
    const when = q.range === 'custom' ? `${q.from.replace('T', ' ')} – ${q.to.replace('T', ' ')}` : rangeWord(q.range || RANGE);
    switch (q.view) {
      case 'ip': return t('lg.says.ip', { v: v(q.ip) }) + ` · ${esc(when)}`;
      case 'domain': return t('lg.says.domain', { v: v(q.domain) }) + ` · ${esc(when)}`;
      case 'rows': return t('lg.says.rows', { v: v(q.ip), w: v(q.domain) }) + ` · ${esc(when)}`;
      case 'slice': return t('lg.says.slice', { a: mono(q.from.replace('T', ' ')), b: mono(q.to.replace('T', ' ')) });
      case 'complaint': return t('lg.says.complaint', { v: v(q.ip), a: mono(q.at.replace('T', ' ')) }) +
        (q.site ? ` · ${mono(q.site)}` : '');
      default: return '';
    }
  }

  /* ================= recent searches: this browser only ================= */
  const RECENT_KEY = `sd_logs_recent:${B.dataset.serverName || ''}`;
  function recent() {
    try { return JSON.parse(localStorage.getItem(RECENT_KEY) || '[]').slice(0, 8); } catch (e) { return []; }
  }
  function remember(text) {
    const r = recent().filter((x) => x !== text);
    r.unshift(text);
    localStorage.setItem(RECENT_KEY, JSON.stringify(r.slice(0, 8)));
  }

  /* ================= the header ================= */
  async function loadHeader() {
    try {
      H = await api('/api/activity/header');
    } catch (e) {
      $('lgHead').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
      return;
    }
    drawHeader();
    if (H.role !== 'operator') $('lgModeSettings').classList.add('hidden');
  }

  /* "21 Dec 2026"; in Persian with Persian digits and month names. */
  const MONTHS = [['Jan', 'ژانویه'], ['Feb', 'فوریه'], ['Mar', 'مارس'], ['Apr', 'آوریل'], ['May', 'مه'], ['Jun', 'ژوئن'],
    ['Jul', 'ژوئیه'], ['Aug', 'اوت'], ['Sep', 'سپتامبر'], ['Oct', 'اکتبر'], ['Nov', 'نوامبر'], ['Dec', 'دسامبر']];
  /* Digits as the language writes them: a time or a date in a sentence. */
  const digits = (v) => (LANG === 'fa' ? String(v).replace(/\d/g, (c) => '۰۱۲۳۴۵۶۷۸۹'[c]) : String(v));
  function dateWords(iso) {
    const [y, m, d] = String(iso || '').split('-').map(Number);
    if (!y || !m || !d) return iso || '';
    return `${digits(d)} ${MONTHS[m - 1][LANG === 'fa' ? 1 : 0]} ${digits(y)}`;
  }

  async function gapSeen() {
    try {
      await api('/api/activity/notice/gap', { method: 'POST' });
      if (H) H.gap = null;
      drawHeader();
    } catch (e) { alert(e.message); }
  }

  function stateWord() {
    return { recording: t('lg.recording'), capped: t('lg.stopped'), failed: t('lg.notRecording'),
      off: t('lg.notRecording'), stopped: t('lg.notRecording'), starting: t('lg.starting') }[H.state] || H.state;
  }
  function foundFrom() {
    const a = (H.addresses || []).join(', ');
    if (H.source === 'config') return t('lg.foundConfig');
    if (H.source === 'sockets') return t('lg.foundSockets', { a: mono(a) });
    if (H.source === 'env') return t('lg.foundEnv', { a: mono(a) });
    return '';
  }

  function sizesChart(sizes, w, h) {
    if (!sizes.length) return '';
    const max = Math.max(...sizes.map((s) => s.bytes), 1);
    const n = 30;
    const bw = w / n;
    const bars = sizes.map((s, i) => {
      const x = (n - sizes.length + i) * bw;
      const bh = Math.max(2, (s.bytes / max) * (h - 4));
      const y = h - bh;
      return `<rect class="${s.kind === 'archive' ? 'lg-bar-arch' : 'lg-bar-hot'}" x="${(x + 1).toFixed(1)}" y="${y.toFixed(1)}"
        width="${Math.max(1, bw - 2).toFixed(1)}" height="${bh.toFixed(1)}" rx="1"><title>${esc(s.day)} · ${esc(size(s.bytes))} · ${esc(t(s.kind === 'archive' ? 'lg.archived' : 'lg.fast'))}</title></rect>`;
    }).join('');
    return `<svg class="lg-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img"
      aria-label="${esc(t('lg.sizes'))}">${bars}</svg>`;
  }

  function drawHeader() {
    if (!H) return;
    const now = H.now;
    const lv = { recording: 'ok', capped: 'bad', failed: 'bad', off: 'off', stopped: 'off', starting: 'warn' }[H.state] || 'off';
    const isOp = H.role === 'operator';
    const d = H.disk;
    const pct = d.limit ? Math.min(100, (100 * d.used) / d.limit) : 0;
    const gaugeLv = pct >= 100 ? 'bad' : pct >= 90 ? 'warn' : 'ok';
    const pl = H.plan;
    let future = '';
    if (pl.stops_in) future = t('lg.stopsIn', { n: pl.stops_in });
    else if (pl.steady_days != null && pl.steady_days < H.policy.keep_days) future = t('lg.keeps', { n: pl.steady_days });
    else if (pl.steady_days != null) future = t('lg.allKept', { n: H.policy.keep_days });
    const td = H.today || {};
    const probs = (H.problems || []).map((p) => `<div class="problem-row lv-${p.level === 'info' ? 'warn' : p.level}">
        <div><b>${esc(msg(p.text))}</b><div class="meta">${t('lg.fix')} ${esc(msg(p.fix))}</div></div>
        ${p.action === 'settings' && isOp ? `<button class="ghost end" data-lg-mode="settings">${t('lg.openSettings')}</button>` : ''}
      </div>`).join('');
    const gap = isOp && H.gap ? `<div class="problem-row lv-warn lg-gap">
        <div><b>${esc(t('lg.gap', { d: dateWords(H.gap.date) }))}</b></div>
        <button class="ghost end" data-lg-gap="1">${t('lg.gapOk')}</button></div>` : '';
    $('lgProblems').innerHTML = gap + probs;
    /* Whose day the numbers are of: the server's (from tomorrow on, always),
       or, for a file begun by an older version, the log's UTC day. */
    const since = mono(digits(td.since || '00:00'));
    const zone = mono(digits(td.zone || ''));
    const dayLabel = td.basis === 'log' ? t('lg.todayLog', { t: since })
      : td.early ? t('lg.todayEarly', { t: since }) : t('lg.today');
    const dayHint = td.basis === 'log' ? t('lg.todayLogHint', { t: since })
      : td.early ? t('lg.todayEarlyHint', { t: since, z: zone }) : t('lg.todayHint', { z: zone });
    const counted = (n) => (td.whole === false ? `<span title="${esc(t('lg.counting'))}">…</span>` : short(n || 0));
    $('lgHead').innerHTML = `
      <div class="lg-blk lg-state lv-${lv}">
        <div class="lg-big"><span class="dot ${lv === 'ok' ? 'live' : lv}"></span>${esc(stateWord())}
          ${isOp ? `<button class="lg-switch ${H.enabled ? 'on' : ''}" data-lg-mode="settings" role="switch"
            aria-checked="${H.enabled}" title="${esc(t(H.enabled ? 'lg.s.switchOff' : 'lg.s.switchOn'))}"><i></i></button>` : ''}</div>
        ${H.interfaces.length ? `<div class="lg-line">${t('lg.on', { i: `<b>${mono(H.interfaces.join(', '))}</b>` })}
          <button class="help-q" aria-expanded="false" data-lg-fold="lgWhy">?</button></div>
          <div id="lgWhy" class="meta hidden">${foundFrom()}</div>` : ''}
        <dl class="lg-kv">
          <dt>${t('lg.lastAnswer')}</dt><dd>${H.last_answer ? t('lg.ago', { s: span(now - H.last_answer) }) : t('lg.never')}</dd>
          <dt>${t('lg.heartbeat')}</dt><dd>${H.heartbeat ? t('lg.ago', { s: span(now - H.heartbeat) }) : t('lg.never')}</dd>
          ${isOp && H.losses && H.losses.any ? `<dt>${t('lg.lost')}</dt><dd class="${H.losses.warn ? 'bad' : ''}">${t('lg.lostVal', { k: num(H.losses.kernel_drops), m: num(H.losses.dropped), l: num(H.losses.late) })}</dd>` : ''}
        </dl>
      </div>
      <div class="lg-blk lg-today">
        <div class="lg-label"><span>${dayLabel}</span>
          <button class="help-q" aria-expanded="false" data-lg-fold="lgDayWhy">?</button></div>
        <div id="lgDayWhy" class="meta hidden">${dayHint}</div>
        <div class="lg-nums">
          <div><b>${counted(td.answers)}</b><span>${t('lg.answers')}</span></div>
          <div><b>${counted(td.conns)}</b><span>${t('lg.conns')}</span></div>
          <div><b>${short(td.ips || 0)}</b><span>${t('lg.ips')}</span></div>
          <div><b>${short(td.names || 0)}</b><span>${t('lg.names')}</span></div>
        </div>
      </div>
      <div class="lg-blk lg-disk">
        <div class="lg-label">${t('lg.disk')}</div>
        <svg class="lg-gauge lv-${gaugeLv}" viewBox="0 0 100 8" preserveAspectRatio="none" role="meter"
          aria-valuenow="${Math.round(pct)}" aria-valuemin="0" aria-valuemax="100"><rect class="lg-track" width="100" height="8" rx="4"/>
          ${pct > 0 ? `<rect class="lg-fill" x="${LANG === 'fa' ? (100 - Math.max(pct, 2)).toFixed(2) : 0}" width="${Math.max(pct, 2).toFixed(2)}" height="8" rx="4"/>` : ''}</svg>
        <div class="lg-line"><b>${size(d.used)}</b> ${d.limit ? t('lg.ofLimit', { l: size(d.limit) }) : `· ${t('lg.noLimit')}`}</div>
        <div class="meta">${t('lg.free', { f: size(d.free) })}${H.rate.hot ? ' · ' + t('lg.perDay', { s: size(H.rate.hot) }) : ''}</div>
        ${future ? `<div class="meta">${esc(future)}</div>` : ''}
      </div>
      <div class="lg-blk lg-sizes">
        <div class="lg-label">${t('lg.sizes')} <span class="meta">${t('lg.r.30d')}</span></div>
        ${sizesChart(H.sizes || [], 300, 56)}
        <div class="legend"><span><i class="sw lg-sw-hot"></i>${t('lg.fast')}: ${num(H.kept.hot)}</span>
          <span><i class="sw lg-sw-arch"></i>${t('lg.archived')}: ${num(H.kept.archived)}</span></div>
      </div>`;
  }

  /* ================= modes ================= */
  function setMode(m, push) {
    if (m === 'settings' && H && H.role !== 'operator') m = 'search';
    MODE = m;
    document.querySelectorAll('[data-lg-mode-btn]').forEach((b) => {
      const on = b.dataset.lgModeBtn === m;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', String(on));
    });
    $('lgSearchView').classList.toggle('hidden', m !== 'search');
    $('lgComplaintView').classList.toggle('hidden', m !== 'complaint');
    $('lgSettingsView').classList.toggle('hidden', m !== 'settings');
    if (m === 'settings') loadSettings();
    if (m === 'complaint' && !$('lgCAt').value && H) $('lgCAt').value = H.local_now;
    if (push) route(m === 'search' ? '' : m);
  }

  function route(r) {
    const h = 'logs' + (r ? '/' + r : '');
    if (location.hash.slice(1) !== h) history.replaceState(null, '', '#' + h);
  }

  /** #logs/ip/192.0.2.10?r=7d, #logs/domain/example.com,
      #logs/complaint/192.0.2.10/2026-12-05T14:20, #logs/settings */
  function follow(hash) {
    const [path, qs] = String(hash || '').split('?');
    const parts = path.split('/').slice(1).map(decodeURIComponent);
    const params = new URLSearchParams(qs || '');
    if (RANGE_KEY[params.get('r')]) setRange(params.get('r'));
    const [what, a, b] = parts;
    if (what === 'settings' && H && H.role !== 'operator') {
      /* The logs account has no settings: the search, as before a search. */
      setMode('search');
      if (!LAST) loadNow();
      return;
    }
    if (what === 'settings') { setMode('settings'); return; }
    if (what === 'complaint') {
      setMode('complaint');
      if (a) $('lgCIp').value = a;
      if (b) $('lgCAt').value = b;
      if (params.get('site')) $('lgCSite').value = params.get('site');
      if (a && b) runComplaint();
      /* "Around now" with the address alone: now is the server's time,
         read fresh (the page may have been left open for hours). */
      else if (a) {
        loadHeader().then(() => {
          if (!H) return;
          $('lgCAt').value = H.local_now;
          runComplaint();
        });
      }
      return;
    }
    setMode('search');
    if (what === 'ip' && a) { $('lgQ').value = a; run(); }
    if (what === 'domain' && a) { $('lgQ').value = a; run(); }
    /* Anything else the box understands: a time slice, an address and a name. */
    if (what === 'q' && a) { $('lgQ').value = a; run(); }
    if (!what && !LAST) loadNow();
  }

  /* ================= search ================= */
  const RANGE_KEY = { '1h': 'lg.r.1h', today: 'lg.r.today', yesterday: 'lg.r.yesterday', '7d': 'lg.r.7d',
    '30d': 'lg.r.30d', custom: 'lg.r.custom' };
  const rangeWord = (r) => t(RANGE_KEY[r] || 'lg.r.today');
  function setRange(r) {
    RANGE = r;
    document.querySelectorAll('[data-lg-range]').forEach((b) => b.classList.toggle('active', b.dataset.lgRange === r));
    $('lgCustom').classList.toggle('hidden', r !== 'custom');
  }

  function request() {
    const q = parse($('lgQ').value, H && H.local_now);
    if (!q.view) return null;
    const req = Object.assign({ range: RANGE, filters: Object.assign({}, FILTERS) }, q);
    if (RANGE === 'custom' && q.range !== 'custom') {
      req.from = $('lgFrom').value;
      req.to = $('lgTo').value;
    }
    if (q.range) req.range = q.range;
    return req;
  }

  /* ================= before any search ================= */
  let NOW = null, NOW_ON = false;
  async function loadNow() {
    NOW_ON = true;
    try { NOW = await api('/api/activity/now'); } catch (e) { NOW = null; }
    if (NOW_ON) drawNow();
  }

  function drawNow() {
    if (!NOW) return;
    const pick = (kind, v) => `<button class="link mono" dir="ltr" data-lg-${kind}="${esc(v)}">${esc(v)}</button>`;
    const table = (title, name, rows) => `<div class="card"><h2>${title}</h2><table class="t lg-top"><thead><tr>
      <th>${t(name)}</th><th class="num">${t('col.n')}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    $('lgOut').innerHTML = !NOW.rows.length ? `<div class="card"><div class="empty">${t('lg.nowNone')}</div></div>`
      : `<div class="split">${table(t('lg.nowIps'), 'col.ip', NOW.ips.map((e) => `<tr><td>${pick('ip', e.ip)}</td>
          <td class="num">${num(e.n)}</td></tr>`).join(''))}
        ${table(t('lg.nowNames'), 'col.name', NOW.names.map((e) => `<tr><td class="name">${pick('domain', e.name)}</td>
          <td class="num">${num(e.n)}</td></tr>`).join(''))}</div>
      <div class="card"><h2>${t('lg.nowRows')}</h2><div class="scroll-x"><table class="t lg-rows">${rowsHead(false)}
        <tbody>${NOW.rows.map((r) => `<tr class="${failedRow(r) ? 'lg-failrow' : ''}">${rowCells(r, pick)}</tr>`).join('')}</tbody></table></div></div>`;
  }

  function drawSays() {
    const q = parse($('lgQ').value, H && H.local_now);
    $('lgSays').innerHTML = $('lgQ').value.trim() ? '→ ' + says(q) : '';
    $('lgSays').classList.toggle('bad', !!$('lgQ').value.trim() && !q.view);
  }

  function drawRecent() {
    const r = recent();
    $('lgRecent').innerHTML = r.length ? `<span class="meta" title="${esc(t('lg.recentHint'))}">${t('lg.recent')}</span>` +
      r.map((x) => `<button class="chip lg-recent mono" dir="ltr" data-lg-recent="${esc(x)}">${esc(x)}</button>`).join('') : '';
  }

  async function run(offset, req) {
    req = req || request();
    if (!req) { drawSays(); return; }
    if (req.view !== 'complaint' && $('lgQ').value.trim()) remember($('lgQ').value.trim());
    drawRecent();
    req = Object.assign({}, req, { offset: offset || 0 });
    PICKED = null;
    if (req.view === 'complaint') {
      setMode('complaint');
      $('lgCIp').value = req.ip;
      $('lgCAt').value = req.at;
      $('lgCSite').value = req.site || '';
      return runComplaint();
    }
    if (req.view === 'ip') route('ip/' + encodeURIComponent(req.ip) + (req.range !== 'today' ? '?r=' + req.range : ''));
    else if (req.view === 'domain') route('domain/' + encodeURIComponent(req.domain) + (req.range !== 'today' ? '?r=' + req.range : ''));
    else route('q/' + encodeURIComponent($('lgQ').value.trim()) + (req.view === 'rows' && req.range !== 'today' ? '?r=' + req.range : ''));
    await job(req, $('lgOut'), drawResult);
  }

  /* A search the page no longer waits for is stopped on the server too:
     it would go on reading days for nobody. */
  const cancelJob = (id) => api(`/api/activity/jobs/${encodeURIComponent(id)}/cancel`, { method: 'POST' }).catch(() => {});
  function dropJob() {
    if (!JOB) return;
    JOB.dropped = true;
    if (JOB.id && !JOB.done) cancelJob(JOB.id);
  }
  /* The range or a filter changed: the search shown, or the one still
     running, again with it. */
  function rerun() {
    const busy = JOB && !JOB.done && !JOB.dropped && JOB.view !== 'complaint';
    if ((LAST && LAST.req.view !== 'complaint') || busy) run();
  }
  async function job(req, out, draw) {
    dropJob();
    NOW_ON = false;
    const me = JOB = { dropped: false, id: null, done: false, view: req.view };
    out.innerHTML = `<div class="alert info lg-busy"><span>${t('lg.working', { p: '' })}</span>
      <button class="ghost" id="lgStop">${t('lg.cancel')}</button></div>`;
    try {
      let j = await api('/api/activity/search', { method: 'POST', body: req });
      me.id = j.id;
      me.done = j.done;
      /* Replaced while it was being asked for. */
      if (me.dropped) { if (!j.done) cancelJob(j.id); return; }
      const stop = $('lgStop');
      if (stop) stop.addEventListener('click', () => api(`/api/activity/jobs/${j.id}/cancel`, { method: 'POST' }).catch(() => {}));
      while (!j.done) {
        if (me.dropped) return;
        const [d, n] = j.progress;
        const p = out.querySelector('.lg-busy span');
        if (p && n) p.textContent = t('lg.working', { p: `${num(d)}/${num(n)}` });
        await new Promise((res) => setTimeout(res, 400));
        j = await api(`/api/activity/jobs/${j.id}`);
        me.done = j.done;
      }
      me.done = true;
      if (me.dropped) return;
      if (j.error) throw new Error(msg(j.error));
      LAST = { req, res: j.result };
      draw(j.result, req, out);
    } catch (e) {
      if (!me.dropped) out.innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
    }
  }

  function notes(res) {
    const o = [];
    if (res.cancelled) o.push(`<div class="alert warn">${t('lg.cancelled')}</div>`);
    if (res.view === 'domain' && !res.archive_read && res.archived) {
      o.push(`<div class="alert info">${t('lg.skipped', { n: res.archived })}
        <button class="ghost" id="lgReadArch">${t('lg.readArchive')}</button></div>`);
    } else if (res.archived) o.push(`<p class="meta">${t('lg.archivedDays', { n: res.archived })}</p>`);
    if (res.missing) o.push(`<p class="meta">${t('lg.missingDays', { n: res.missing })}</p>`);
    return o.join('');
  }

  function tiles(list) {
    return `<div class="lg-tiles">${list.filter(Boolean).map(([label, value, sub, lv]) => `
      <div class="lg-tile${lv ? ' lv-' + lv : ''}"><span class="lg-label">${label}</span><b>${value}</b>${sub ? `<span class="meta">${sub}</span>` : ''}</div>`).join('')}</div>`;
  }

  function badge(e) {
    if (e.ours && e.upstream) return `<span class="tag lg-both">${t('lg.b.both')}</span>`;
    if (e.ours) return `<span class="tag lg-ours">${t('lg.b.ours')}</span>`;
    if (e.upstream) return `<span class="tag lg-up">${t('lg.b.upstream')}</span>`;
    if (e.conn) return `<span class="tag lg-ours">${t('lg.b.conn')}</span>`;
    return '';
  }

  function heatmap(heat) {
    const days = heat.days;
    if (!days.length) return '';
    const cw = 16, ch = 14, left = 64, top = 16;
    const w = left + 24 * cw + 4, h = top + days.length * ch + 2;
    const max = Math.max(1, ...heat.cells.map((c) => c[2] + c[3]));
    const step = (v) => (v <= 0 ? 0 : Math.min(5, 1 + Math.floor((4 * Math.log1p(v)) / Math.log1p(max))));
    const hours = [0, 3, 6, 9, 12, 15, 18, 21].map((hh) =>
      `<text x="${left + hh * cw + 1}" y="11" class="lg-axis">${pad(hh)}</text>`).join('');
    const labels = days.map((d, i) => `<text x="${left - 6}" y="${top + i * ch + 10}" class="lg-axis" text-anchor="end">${d.slice(5)}</text>`).join('');
    const empty = [];
    for (let i = 0; i < days.length; i++) {
      for (let hh = 0; hh < 24; hh++) empty.push(`<rect class="lg-h0" x="${left + hh * cw}" y="${top + i * ch}" width="${cw - 2}" height="${ch - 2}" rx="2"/>`);
    }
    const cells = heat.cells.map(([di, hh, dns, conn, bad]) => {
      const x = left + hh * cw, y = top + di * ch;
      const tip = `${days[di]} ${pad(hh)}:00 · ${num(dns)} ${t('lg.answers')} · ${num(conn)} ${t('lg.b.conn')}` + (bad ? ` · ${num(bad)} ✕` : '');
      return `<g><rect class="lg-h${step(dns + conn)}" x="${x}" y="${y}" width="${cw - 2}" height="${ch - 2}" rx="2"><title>${esc(tip)}</title></rect>` +
        (bad ? `<path class="lg-hbad" d="M${x + cw - 8} ${y}h6v6z"/>` : '') + '</g>';
    }).join('');
    return `<svg class="lg-heat" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="${esc(t('lg.heat'))}" dir="ltr">
      ${hours}${labels}${empty.join('')}${cells}</svg>
      <div class="legend lg-ramp"><span>${t('lg.less')}</span>${[1, 2, 3, 4, 5].map((i) => `<i class="lg-h${i}"></i>`).join('')}<span>${t('lg.more')}</span>
        <span class="lg-badkey"><i class="lg-hbadkey"></i>${t('lg.c.legend.bad')}</span></div>`;
  }

  /** The names, by site: what an operator calls them. A bar each, the
      share that went through us in the second hue. */
  function sites(names) {
    const by = new Map();
    for (const e of names) {
      const k = e.site || e.name;
      const x = by.get(k) || { site: k, n: 0, ours: 0, failed: 0 };
      x.n += e.dns + e.conn;
      x.ours += e.ours + e.conn;
      x.failed += e.failed;
      by.set(k, x);
    }
    const top = [...by.values()].sort((a, b) => b.n - a.n).slice(0, 9);
    if (!top.length) return `<div class="empty">${t('lg.nothing')}</div>`;
    const max = top[0].n;
    return `<table class="t lg-sites"><tbody>${top.map((x) => `<tr>
      <td class="mono" dir="ltr">${esc(x.site)}</td>
      <td class="lg-barcell"><svg viewBox="0 0 100 10" preserveAspectRatio="none" class="lg-sbar">
        <rect class="lg-sb-up" width="${(100 * x.n / max).toFixed(1)}" height="10" rx="2"/>
        <rect class="lg-sb-ours" width="${(100 * Math.min(x.ours, x.n) / max).toFixed(1)}" height="10" rx="2"/></svg></td>
      <td class="num">${short(x.n)}</td><td class="num">${x.failed ? `<span class="tag bad">${num(x.failed)}</span>` : ''}</td></tr>`).join('')}
      </tbody></table><div class="legend"><span><i class="sw lg-sw-ours"></i>${t('lg.b.ours')}</span><span><i class="sw lg-sw-up"></i>${t('lg.b.upstream')}</span></div>`;
  }

  function nameRows(res) {
    return res.names.map((e) => `<tr class="${e.failed ? 'lg-failrow' : ''}">
      <td class="name"><button class="link mono" dir="ltr" data-lg-pick="${esc(e.name)}">${esc(e.name)}</button></td>
      <td class="num">${num(e.dns)}</td><td class="num">${num(e.conn)}</td>
      <td class="num">${e.down || e.up ? esc(size(e.down + e.up)) : ''}</td>
      <td dir="ltr">${esc(e.first_when.slice(5))}</td><td dir="ltr">${esc(e.last_when.slice(5))}</td>
      <td>${badge(e)}</td><td class="num">${e.failed ? `<span class="tag bad">${num(e.failed)}</span>` : ''}</td></tr>`).join('');
  }

  function drawResult(res, req, out) {
    const o = [notes(res)];
    if (res.view === 'ip') {
      const T = res.totals;
      o.push(`<div class="card lg-title"><h2>${mono(res.ip)} <span class="meta">${esc(T.first_when)} → ${esc(T.last_when)}</span></h2>
        <div class="btn-line end">
          ${STANDALONE ? '' : `<button class="ghost" data-lg-watch="${esc(res.ip)}">${t('lg.watch')}</button>`}
          <button class="ghost" data-lg-complain="${esc(res.ip)}">${t('lg.checkThis')}</button>
          <button class="ghost" data-lg-csv>${t('lg.csv')}</button></div></div>`);
      o.push(tiles([
        [t('lg.t.dns'), short(T.dns), t('lg.t.ours', { n: short(T.ours) })],
        [t('lg.t.conn'), short(T.conn), ''],
        [t('lg.t.data'), esc(size(T.down + T.up)), `↓ ${esc(size(T.down))} · ↑ ${esc(size(T.up))}`],
        [t('lg.t.names'), num(T.names), ''],
        [t('lg.t.failed'), num(T.failed), T.failed ? `${num(T.conn_failed)} ${t('lg.b.conn')} · ${num(T.no_sni)} no-SNI` : '', T.failed ? 'bad' : ''],
      ]));
      o.push(`<div class="split lg-ipsplit">
        <div class="card"><h2>${t('lg.heat')} <button class="help-q" aria-expanded="false" data-lg-fold="lgHeatWhy">?</button></h2>
          <p id="lgHeatWhy" class="hint hidden">${t('lg.heatHint')}</p>
          ${heatmap(res.heat)}</div>
        <div class="card"><h2>${t('lg.sites')}</h2>${sites(res.names)}</div></div>
        <div class="card"><h2>${t('lg.namesOf')} <span class="meta">${num(res.names_total)}</span></h2>
          <div class="scroll"><table class="t lg-names"><thead><tr>
          <th>${t('col.name')}</th><th class="num">${t('col.answers')}</th><th class="num">${t('col.conns')}</th>
          <th class="num">${t('col.data')}</th><th>${t('col.first')}</th><th>${t('col.last')}</th><th>${t('col.how')}</th><th class="num">${t('col.failed')}</th>
          </tr></thead><tbody>${nameRows(res)}</tbody></table></div></div>
        <div id="lgPicked"></div>`);
    } else if (res.view === 'domain') {
      const T = res.totals;
      o.push(`<div class="card lg-title"><h2>${mono(res.domain)} <span class="meta">${t('lg.subnames')}: ${num(T.names)}</span></h2>
        <div class="btn-line end">${STANDALONE ? '' : `
          <button class="ghost" data-lg-probe="${esc(res.domain)}">${t('lg.probe')}</button>
          <button class="ghost" data-lg-lookup="${esc(res.domain)}">${t('lg.lookup')}</button>
          ${H && H.role === 'operator' ? `<button class="ghost" data-lg-add="${esc(res.domain)}">${t('lg.addList')}</button>` : ''}`}
        </div></div>`);
      o.push(tiles([
        [t('lg.t.ips'), num(T.ips), ''],
        [t('lg.t.dns'), short(T.n), ''],
        [t('lg.t.oursIps'), num(T.ours), t('lg.t.ips')],
        [t('lg.t.upIps'), num(T.upstream), t('lg.t.ips'), T.upstream && T.ours ? 'warn' : ''],
        [t('lg.t.failed'), num(T.failed), t('lg.t.ips'), T.failed ? 'bad' : ''],
      ]));
      o.push(`<div class="card"><h2>${timelineTitle(res)}</h2>${timeline(res.timeline)}</div>`);
      o.push(`<div class="split lg-domsplit">
        <div class="card"><h2>${t('lg.ipsOf')} <span class="meta">${num(res.ips_total)}</span></h2>
          <div class="scroll"><table class="t"><thead><tr><th>${t('col.ip')}</th><th class="num">${t('col.n')}</th>
          <th class="num">${t('col.hours')}</th><th>${t('col.first')}</th><th>${t('col.last')}</th><th>${t('col.how')}</th><th class="num">${t('col.failed')}</th></tr></thead>
          <tbody>${res.ips.map((e) => `<tr class="${e.failed ? 'lg-failrow' : ''}">
            <td><button class="link mono" dir="ltr" data-lg-ip="${esc(e.ip)}">${esc(e.ip)}</button></td>
            <td class="num">${num(e.n)}</td><td class="num">${num(e.hours)}</td>
            <td dir="ltr">${esc(e.first_when.slice(5))}</td><td dir="ltr">${esc(e.last_when.slice(5))}</td>
            <td>${badge(e)}</td><td class="num">${e.failed ? '<span class="tag bad">✕</span>' : ''}</td></tr>`).join('')}</tbody></table></div></div>
        <div class="card"><h2>${t('lg.subnames')}</h2><div class="scroll"><table class="t"><tbody>
          ${res.names.map((e) => `<tr><td class="name mono" dir="ltr">${esc(e.name)}</td><td class="num">${num(e.n)}</td><td class="num meta">${num(e.ips)} ${t('lg.ips')}</td></tr>`).join('')}
          </tbody></table></div></div></div>`);
    } else if (res.view === 'slice') {
      const T = res.totals;
      o.push(tiles([
        [t('lg.t.ips'), num(T.ips), ''], [t('lg.t.dns'), short(T.dns), ''],
        [t('lg.t.conn'), short(T.conn), ''], [t('lg.t.names'), num(T.names), ''],
        [t('lg.t.failed'), num(T.failed), '', T.failed ? 'bad' : ''],
      ]));
      const top = (rows, key, link) => rows.map((e) => `<tr class="${e.failed ? 'lg-failrow' : ''}">
        <td>${link ? `<button class="link mono" dir="ltr" data-lg-${key}="${esc(e[key])}">${esc(e[key])}</button>` : mono(e[key])}</td>
        <td class="num">${num(e.dns)}</td><td class="num">${num(e.conn)}</td><td class="num">${e.failed ? `<span class="tag bad">${num(e.failed)}</span>` : ''}</td></tr>`).join('');
      const head = (k) => `<thead><tr><th>${t(k)}</th><th class="num">${t('col.answers')}</th><th class="num">${t('col.conns')}</th><th class="num">${t('col.failed')}</th></tr></thead>`;
      o.push(`<div class="split"><div class="card"><h2>${t('lg.topIps')}</h2><div class="scroll short"><table class="t">${head('col.ip')}<tbody>${top(res.top_ips, 'ip', true)}</tbody></table></div></div>
        <div class="card"><h2>${t('lg.topNames')}</h2><div class="scroll short"><table class="t">${head('col.name')}<tbody>${top(res.top_names, 'name', false)}</tbody></table></div></div></div>`);
      o.push(rowsCard(res, true));
    } else {
      o.push(rowsCard(res, true));
    }
    out.innerHTML = o.join('');
  }

  function timelineTitle(res) {
    return res.timeline.length > 72 ? t('lg.timelineDay') : t('lg.timeline');
  }
  function timeline(pts) {
    if (!pts.length) return `<div class="empty">${t('lg.nothing')}</div>`;
    let series = pts;
    if (pts.length > 72) {
      const by = new Map();
      for (const [ts, c] of pts) {
        const d = Math.floor(ts / 86400) * 86400;
        by.set(d, Math.max(by.get(d) || 0, c));
      }
      series = [...by.entries()].sort((a, b) => a[0] - b[0]);
    }
    const w = 900, h = 120, left = 40, bottom = 18;
    const max = Math.max(...series.map((p) => p[1]), 1);
    const t0 = series[0][0], t1 = series[series.length - 1][0];
    const n = series.length;
    const bw = (w - left) / Math.max(n, 1);
    const bars = series.map(([ts, c], i) => {
      const bh = Math.max(1.5, (c / max) * (h - bottom - 8));
      const label = new Date(ts * 1000);
      return `<rect class="lg-tl" x="${(left + i * bw + 1).toFixed(1)}" y="${(h - bottom - bh).toFixed(1)}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${bh.toFixed(1)}" rx="1.5">
        <title>${esc(label.toISOString().slice(0, 16).replace('T', ' '))} UTC · ${num(c)} ${t('lg.ips')}</title></rect>`;
    }).join('');
    const fmt = (ts) => new Date(ts * 1000).toISOString().slice(5, 16).replace('T', ' ');
    return `<svg class="lg-tlsvg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" dir="ltr">
      <text x="${left - 6}" y="12" class="lg-axis" text-anchor="end">${num(max)}</text>
      <line x1="${left}" x2="${w}" y1="${h - bottom}" y2="${h - bottom}" class="lg-base"/>${bars}
      <text x="${left}" y="${h - 4}" class="lg-axis">${fmt(t0)}</text>
      <text x="${w}" y="${h - 4}" class="lg-axis" text-anchor="end">${fmt(t1)}</text></svg>`;
  }

  function what(r) {
    if (r.kind === 'dns') {
      const bad = r.rcode === 'SERVFAIL' || r.rcode === 'REFUSED';
      return `${esc(t('k.dns', { t: r.type }))} · ${bad ? `<span class="tag bad">${esc(r.rcode)}</span>` : esc(r.rcode)} · ` +
        `<span class="tag ${r.proxied ? 'lg-ours' : 'lg-up'}">${t(r.proxied ? 'lg.b.ours' : 'lg.b.upstream')}</span>`;
    }
    return `${t('k.conn')} · ` + (r.result === 'ok'
      ? esc(t('k.bytes', { d: size(r.down), u: size(r.up), s: r.seconds }))
      : `<span class="tag bad">${esc(t('k.failed', { r: r.result }))}</span>`);
  }

  const rowsHead = (more) => `<thead><tr><th>${t('col.when')}</th><th>${t('col.ip')}</th><th>${t('col.name')}</th>
    <th>${t('col.what')}</th><th class="num">${t('col.n')}</th>${more ? '<th></th>' : ''}</tr></thead>`;
  /** `link(kind, value)`: how an address or a name leads to its profile. */
  const rowCells = (r, link) => `<td dir="ltr" class="mono">${esc(r.when)}${r.ended ? ` <span class="meta" title="${esc(t('k.ended'))}">${t('k.endedShort')}</span>` : ''}</td>
    <td dir="ltr" class="mono">${link ? link('ip', r.ip) : esc(r.ip)}</td>
    <td dir="ltr" class="name mono">${link && r.name ? link('domain', r.name) : esc(r.name || '-')}</td><td>${what(r)}</td>
    <td class="num">${r.kind === 'dns' ? num(r.count) : ''}</td>`;
  function rowsCard(res, paged) {
    if (!res.rows || !res.rows.length) return `<div class="card"><div class="empty">${t('lg.nothing')}</div></div>`;
    const a = (res.offset || 0) + 1, b = (res.offset || 0) + res.rows.length;
    const total = res.total != null ? res.total : res.rows_total;
    return `<div class="card"><div class="toolbar"><h2>${t('lg.rows', { a, b, n: total })}</h2>
      <div class="end btn-line">
      ${paged ? `<button class="ghost" data-lg-page="prev" ${res.prev ? '' : 'disabled'}>${t('lg.prev')}</button>
      <button class="ghost" data-lg-page="next" ${res.next ? '' : 'disabled'}>${t('lg.next')}</button>` : ''}
      <button class="ghost" data-lg-csv>${t('lg.csv')}</button></div></div>
      <div class="scroll tall"><table class="t lg-rows">${rowsHead(true)}<tbody>${res.rows.map((r, i) => `<tr class="${failedRow(r) ? 'lg-failrow' : ''}">
        ${rowCells(r)}
        <td><button class="icon-btn lg-copy" data-lg-copy="${i}" title="${esc(t('lg.copy'))}">⧉</button></td></tr>`).join('')}</tbody></table></div></div>`;
  }
  const failedRow = (r) => (r.kind === 'dns' ? (r.rcode === 'SERVFAIL' || r.rcode === 'REFUSED') : r.result !== 'ok');

  /* ================= a complaint ================= */
  async function runComplaint() {
    const req = { view: 'complaint', ip: $('lgCIp').value.trim(), at: $('lgCAt').value,
      window: +document.querySelector('[data-lg-win].active').dataset.lgWin, site: $('lgCSite').value.trim() };
    route('complaint/' + encodeURIComponent(req.ip) + '/' + encodeURIComponent(req.at) + (req.site ? '?site=' + encodeURIComponent(req.site) : ''));
    await job(req, $('lgCOut'), drawComplaint);
  }

  function strip(res) {
    const w = 900, h = 92, left = 56, right = 10, mid = (left + w - right) / 2;
    const win = res.window;
    const x = (dt) => left + ((dt + win) / (2 * win)) * (w - left - right);
    const ticks = [-win, -win / 2, 0, win / 2, win].map((dt) =>
      `<line x1="${x(dt)}" x2="${x(dt)}" y1="12" y2="${h - 18}" class="lg-grid"/><text x="${x(dt)}" y="${h - 4}" class="lg-axis" text-anchor="middle">${dt === 0 ? '0' : (dt > 0 ? '+' : '−') + Math.abs(dt / 60) + "'"}</text>`).join('');
    const dots = res.dots.map(([dt, kind, good, bad]) => {
      const cx = x(dt).toFixed(1);
      if (kind === 'dns') {
        return `<circle cx="${cx}" cy="30" r="4" class="${bad ? 'lg-d-bad' : good ? 'lg-d-ours' : 'lg-d-up'}"/>`;
      }
      return bad ? `<path d="M${cx - 4} 56l8 8m0-8l-8 8" class="lg-d-x"/>`
        : `<rect x="${cx - 3.5}" y="56.5" width="7" height="7" rx="1.5" class="lg-d-ok"/>`;
    }).join('');
    return `<svg class="lg-strip" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" dir="ltr" role="img">
      ${ticks}
      <text x="${left - 8}" y="34" class="lg-axis" text-anchor="end">${t('lg.c.lane.dns')}</text>
      <text x="${left - 8}" y="64" class="lg-axis" text-anchor="end">${t('lg.c.lane.conn')}</text>
      <line x1="${mid}" x2="${mid}" y1="6" y2="${h - 18}" class="lg-now"/>
      <text x="${mid + 4}" y="12" class="lg-axis lg-nowt">${t('lg.c.reported')} ${esc(res.at_when.slice(11, 16))}</text>
      ${dots}</svg>
      <div class="legend"><span><i class="lg-k lg-d-ours"></i>${t('lg.c.legend.ours')}</span><span><i class="lg-k lg-d-up"></i>${t('lg.c.legend.up')}</span>
      <span><i class="lg-k sq lg-d-ok"></i>${t('lg.c.legend.ok')}</span><span><i class="lg-k lg-d-bad"></i>${t('lg.c.legend.bad')}</span></div>`;
  }

  function drawComplaint(res, req, out) {
    const o = [notes(res)];
    if (res.conn_ended) o.push(`<p class="meta">${t('lg.c.ended', { h: num(res.ended_extra_s / 3600) })}</p>`);
    const icon = { bad: '✕', warn: '!', ok: '✓' };
    o.push(`<div class="card"><h2>${t('lg.c.found')} <span class="meta">${mono(res.ip)} · ${mono(res.from_when.slice(11))} – ${mono(res.to_when.slice(11))}</span>
      <span class="btn-line end">${STANDALONE ? '' : `<button class="ghost" data-lg-watch="${esc(res.ip)}">${t('lg.watch')}</button>`}
      <button class="ghost" data-lg-ip="${esc(res.ip)}">${t('lg.profile')}</button>
      <button class="ghost" data-lg-csv>${t('lg.csv')}</button></span></h2>
      ${res.findings.map((f) => `<div class="lg-finding lv-${f.level}">
        <span class="lg-ficon">${icon[f.level] || '·'}</span>
        <div><b>${esc(msg(f.text))}</b><div class="meta">${t('lg.fix')} ${esc(msg(f.fix))}</div>
        ${f.code === 'silent' ? `<div class="lg-around">${res.around.before ? t('lg.c.lastBefore', { t: `<button class="link mono" dir="ltr" data-lg-recheck="${esc(res.around.before)}">${esc(res.around.before)}</button>` }) : ''}
          ${res.around.after ? t('lg.c.firstAfter', { t: `<button class="link mono" dir="ltr" data-lg-recheck="${esc(res.around.after)}">${esc(res.around.after)}</button>` }) : ''}
          ${!res.around.before && !res.around.after ? `<span class="meta">${t('lg.c.notToday')}</span>` : ''}</div>` : ''}
        ${f.names ? `<div class="lg-fnames">${f.names.map((n) => `<span class="lg-fname"><span class="mono" dir="ltr">${esc(n.name)}</span>
          <span class="meta">×${num(n.n)}</span>${STANDALONE ? '' : `
          <button class="link" data-lg-probe="${esc(n.name)}">${t('lg.probe')}</button>
          ${H && H.role === 'operator' && !n.listed ? `<button class="link" data-lg-add="${esc(n.name)}">${t('lg.addList')}</button>` : ''}`}</span>`).join('')}</div>` : ''}
        </div></div>`).join('')}</div>`);
    if (res.dots.length) {
      o.push(tiles([
        [t('lg.t.dns'), num(res.totals.dns), t('lg.t.ours', { n: num(res.totals.ours) })],
        [t('lg.t.conn'), num(res.totals.conn), ''],
        [t('lg.t.failed'), num(res.totals.failed), '', res.totals.failed ? 'bad' : ''],
      ]));
      o.push(`<div class="card"><h2>${t('lg.c.strip', { a: mono(res.from_when.slice(11)), b: mono(res.to_when.slice(11)) })}</h2><div class="scroll-x lg-stripwrap">${strip(res)}</div></div>`);
      o.push(rowsCard({ rows: res.rows, rows_total: res.rows_total, offset: 0 }, false));
    }
    out.innerHTML = o.join('');
  }

  /* ================= settings: the operator ================= */
  async function loadSettings() {
    try {
      SET = await api('/api/activity/settings');
    } catch (e) {
      $('lgSettingsView').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
      return;
    }
    drawSettings();
    preview();
  }

  function drawSettings() {
    const s = SET, p = s.policy;
    const found = s.found.error ? `<span class="tag bad">${esc(s.found.error)}</span>` :
      mono((s.found.interfaces || []).join(', '));
    $('lgSettingsView').innerHTML = `
      <div class="card"><h2>${t('lg.s.recording')}</h2>
        <div class="lg-setrow"><div class="lg-big lv-${s.enabled ? 'ok' : 'off'}"><span class="dot ${s.enabled ? 'live' : 'off'}"></span>${t(s.enabled ? 'lg.recording' : 'lg.notRecording')}</div>
          <button class="${s.enabled ? 'danger' : 'primary'}" id="lgSwitch" data-writes>${t(s.enabled ? 'lg.s.switchOff' : 'lg.s.switchOn')}</button>
          <span class="hint">${t(s.enabled ? 'lg.s.offHint' : 'lg.s.onHint')}</span></div>
        <div id="lgSwitchOut"></div>
        <div class="form">
          <label for="lgIface">${t('lg.s.iface')}</label>
          <div><input id="lgIface" dir="ltr" size="18" value="${esc((s.interfaces || []).join(', '))}" placeholder="${esc((s.found.interfaces || []).join(', '))}" data-writes>
            <p class="hint">${t('lg.s.ifaceAuto', { i: found })} · ${t('lg.s.ifaceHint')}</p></div>
        </div></div>
      <div class="card"><h2>${t('lg.s.keeping')}</h2>
        <div class="form lg-form">
          <label for="lgHot">${t('lg.s.hot')}</label>
          <div><input id="lgHot" type="number" min="1" max="3660" value="${p.hot_days}" data-writes class="lg-n">
            <p class="hint">${t('lg.s.hotHint')}</p></div>
          <label for="lgKeep">${t('lg.s.keep')}</label>
          <div><input id="lgKeep" type="number" min="1" max="3660" value="${p.keep_days}" data-writes class="lg-n"></div>
          <label for="lgGb">${t('lg.s.limit')}</label>
          <div><input id="lgGb" type="number" min="0" step="1" value="${p.max_gb}" data-writes class="lg-n"> ${t('lg.s.gb')}
            <span class="meta">${t('lg.s.and')}</span>
            <input id="lgShare" type="number" min="0" max="90" step="1" value="${p.max_share}" data-writes class="lg-n"> ${t('lg.s.share')}
            <p class="hint" id="lgLimitIs"></p></div>
          <span class="lbl">${t('lg.s.atLimit')}</span>
          <div class="choices">
            <label class="check"><input type="radio" name="lgAt" value="delete-oldest" ${p.at_limit === 'delete-oldest' ? 'checked' : ''} data-writes> ${t('lg.s.delete')}</label>
            <label class="check"><input type="radio" name="lgAt" value="stop" ${p.at_limit === 'stop' ? 'checked' : ''} data-writes> ${t('lg.s.stop')}</label>
            <p class="hint">${t('lg.s.never')}</p></div>
        </div>
        <div id="lgPreview" class="lg-preview"></div>
        <div class="btn-line"><button id="lgSave" class="primary" data-writes>${t('lg.s.save')}</button><span id="lgSaveOut"></span></div>
      </div>
      <div class="card"><h2>${t('lg.s.days')} <span class="meta">${num(s.days.length)}</span> <button class="help-q" aria-expanded="false" data-lg-fold="lgDaysWhy">?</button></h2>
        <p id="lgDaysWhy" class="hint hidden">${t('lg.s.daysHint')}</p>
        <div class="scroll short"><table class="t"><thead><tr><th>${t('col.day')}</th><th>${t('col.kind')}</th><th class="num">${t('col.size')}</th><th></th></tr></thead>
        <tbody>${s.days.map((d) => `<tr><td dir="ltr" class="mono">${esc(d.day)}</td>
          <td><span class="tag ${d.kind === 'hot' ? 'lg-ours' : ''}">${t(d.kind === 'hot' ? 'lg.fast' : 'lg.archived')}</span></td>
          <td class="num">${esc(size(d.bytes))}</td>
          <td>${d.kind === 'archive' ? `<a class="link" href="${BASE}/api/activity/archive/${esc(d.day)}" download>${t('lg.s.download')}</a>` : ''}</td></tr>`).join('')}</tbody></table></div></div>`;
    ['lgHot', 'lgKeep', 'lgGb', 'lgShare'].forEach((id) => $(id).addEventListener('input', preview));
    document.querySelectorAll('input[name="lgAt"]').forEach((el) => el.addEventListener('change', preview));
  }

  function policyForm() {
    return { hot_days: +$('lgHot').value, keep_days: +$('lgKeep').value, max_gb: +$('lgGb').value,
      max_share: +$('lgShare').value, at_limit: document.querySelector('input[name="lgAt"]:checked').value };
  }

  let previewTimer = null;
  function preview() {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(async () => {
      try {
        PREVIEW = await api('/api/activity/settings/preview', { method: 'POST', body: policyForm() });
        drawPreview();
      } catch (e) {
        $('lgPreview').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
      }
    }, 200);
  }

  function drawPreview() {
    const p = PREVIEW, s = SET;
    $('lgLimitIs').innerHTML = t('lg.s.limitIs', { l: `<b>${p.limit ? size(p.limit) : t('lg.noLimit')}</b>`, d: size(s.disk.total) });
    const lines = [];
    if (p.rate.hot) {
      lines.push(t('lg.s.keepAbout', { n: `<b>${num(p.steady_days)}</b>`, s: `<b>${size(p.steady_bytes)}</b>`, r: size(p.rate.hot) }));
    } else lines.push(t('lg.s.noRate'));
    if (!p.fast_fits) lines.push(`<span class="bad-text">${t('lg.s.fastBig', { s: size(p.fast_bytes) })}</span>`);
    if (p.stops_in) lines.push(`<span class="warn-text">${t('lg.s.stops', { n: p.stops_in })}</span>`);
    if (p.archive_now.length) lines.push(t('lg.s.archNow', { n: p.archive_now.length }));
    lines.push(p.delete_now.length
      ? `<span class="bad-text">${t('lg.s.delNow', { n: p.delete_now.length, s: size(p.delete_bytes),
        d: mono(p.delete_now.length > 3 ? `${p.delete_now[0]} … ${p.delete_now[p.delete_now.length - 1]}` : p.delete_now.join(', ')) })}</span>`
      : t('lg.s.delNone'));
    const name = B.dataset.serverName || '';
    $('lgPreview').innerHTML = `<b>${t('lg.s.preview')}</b> ${lines.join(' ')}` +
      (p.needs_confirm ? `<div class="confirm-row"><label for="lgConfirm">${t('lg.s.typeName', { s: `<code>${esc(name)}</code>` })}</label>
        <input id="lgConfirm" size="20" dir="ltr" autocomplete="off" data-writes></div>` : '');
  }

  /* ================= changing it ================= */
  /** After a change the dashboard restarts to use it: wait until it answers
      again, then read everything anew. */
  async function afterRestart(out) {
    out.innerHTML = `<div class="alert ok">${t('lg.s.restarting')}</div>`;
    await new Promise((r) => setTimeout(r, 2500));
    for (let i = 0; i < 40; i++) {
      try {
        await api('/api/activity/header');
        break;
      } catch (e) {
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
    await loadHeader();
    if (MODE === 'settings') await loadSettings();
  }

  function askSwitchOff() {
    const name = B.dataset.serverName || '';
    $('lgSwitchOut').innerHTML = `<div class="confirm-row lg-confirm">
      <label for="lgOffName">${t('lg.s.typeName', { s: `<code>${esc(name)}</code>` })}</label>
      <input id="lgOffName" size="20" dir="ltr" autocomplete="off" data-writes>
      <button class="danger" id="lgOffGo" data-writes>${t('lg.s.switchOffNow')}</button></div>
      <div id="lgSwitchErr" role="alert"></div>`;
    $('lgOffName').focus();
  }

  async function doSwitch(on) {
    const out = $('lgSwitchOut');
    const body = { on };
    /* Switching off keeps its box on a refusal, so a typo is fixed in place. */
    const say = on ? out : document.getElementById('lgSwitchErr');
    if (!on) body.confirm = $('lgOffName').value;
    say.innerHTML = `<div class="meta">${t(on ? 'lg.s.testing' : 'lg.s.saving')}</div>`;
    try {
      await api('/api/activity/switch', { method: 'POST', body });
      await afterRestart(out);
    } catch (e) {
      say.innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
    }
  }

  async function save() {
    const out = $('lgSaveOut');
    const body = Object.assign(policyForm(), { interfaces: $('lgIface').value });
    if ($('lgConfirm')) body.confirm = $('lgConfirm').value;
    $('lgSave').disabled = true;
    out.textContent = t('lg.s.saving');
    try {
      await api('/api/activity/settings', { method: 'POST', body });
      await afterRestart($('lgPreview'));
      out.textContent = '';
    } catch (e) {
      out.innerHTML = `<span class="bad-text">${esc(e.message)}</span>`;
    } finally {
      if ($('lgSave')) $('lgSave').disabled = false;
    }
  }

  /* ================= wiring ================= */
  function copyRow(i) {
    const rows = LAST && (LAST.res.rows || []);
    const r = rows[i];
    if (!r) return;
    const text = [r.when, r.ip, r.kind, r.name, r.type || '', r.rcode || '', r.kind === 'dns' ? (r.proxied ? 'ours' : 'upstream') : r.result,
      r.count || '', r.down || '', r.up || '', r.seconds || ''].join('\t');
    navigator.clipboard.writeText(text).catch(() => {});
  }

  async function exportCsv() {
    if (!LAST) return;
    try {
      const r = await api('/api/activity/export', { method: 'POST', body: LAST.req, raw: true });
      const blob = await r.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = (r.headers.get('Content-Disposition') || '').split('filename="')[1]?.replace('"', '') || 'logs.csv';
      document.body.appendChild(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    } catch (e) {
      alert(e.message);
    }
  }

  ROOT.addEventListener('click', (e) => {
    const el = e.target.closest('button, a');
    if (!el || !ROOT.contains(el)) return;
    const d = el.dataset;
    if (d.lgModeBtn) { setMode(d.lgModeBtn, true); return; }
    if (el.id === 'lgSwitch') { if (SET && SET.enabled) askSwitchOff(); else doSwitch(true); return; }
    if (el.id === 'lgOffGo') { doSwitch(false); return; }
    if (el.id === 'lgSave') { save(); return; }
    if (d.lgMode) { setMode(d.lgMode, true); return; }
    if (d.lgRange) { setRange(d.lgRange); rerun(); return; }
    if (d.lgKind) { FILTERS.kind = d.lgKind; segOn('lgKind', d.lgKind); rerun(); return; }
    if (d.lgSide) { FILTERS.side = d.lgSide; segOn('lgSide', d.lgSide); rerun(); return; }
    if (d.lgWin) { segOn('lgWin', d.lgWin); return; }
    if (d.lgRecent) { $('lgQ').value = d.lgRecent; drawSays(); run(); return; }
    if (d.lgFold) {
      const box = $(d.lgFold);
      const open = box.classList.toggle('hidden') === false;
      el.setAttribute('aria-expanded', String(open));
      return;
    }
    if (d.lgDomain) { e.preventDefault(); setMode('search'); $('lgQ').value = d.lgDomain; drawSays(); run(); return; }
    if (d.lgIp) { e.preventDefault(); setMode('search'); $('lgQ').value = d.lgIp; drawSays(); run(); return; }
    if (d.lgPick && LAST) {
      const req = Object.assign({}, LAST.req, { view: 'rows', domain: d.lgPick === '(no SNI)' ? '' : d.lgPick });
      PICKED = d.lgPick;
      job(req, $('lgPicked'), (res, rq, out) => {
        LAST = { req: rq, res };
        out.innerHTML = `<h2 class="lg-sub">${t('lg.rowsOf', { v: mono(PICKED) })}</h2>` + rowsCard(res, true);
        out.scrollIntoView({ block: 'nearest' });
      });
      return;
    }
    /* The server says where the next and the previous pages begin. */
    if (d.lgPage !== undefined && LAST && LAST.res[d.lgPage]) { job(Object.assign({}, LAST.req, LAST.res[d.lgPage]), el.closest('#lgPicked') || $('lgOut'), drawResult); return; }
    if (d.lgCopy !== undefined) { copyRow(+d.lgCopy); el.textContent = '✓'; return; }
    if ('lgCsv' in d) { exportCsv(); return; }
    if (d.lgGap) { gapSeen(); return; }
    if (d.lgComplain) { setMode('complaint', true); $('lgCIp').value = d.lgComplain; if (H) $('lgCAt').value = H.local_now; return; }
    if (d.lgWatch || d.lgProbe || d.lgLookup || d.lgAdd) {
      document.dispatchEvent(new CustomEvent('sd:logs-go', { detail: { watch: d.lgWatch, probe: d.lgProbe, lookup: d.lgLookup, add: d.lgAdd } }));
      return;
    }
    if (el.id === 'lgReadArch' && LAST) { job(Object.assign({}, LAST.req, { archive: true }), $('lgOut'), drawResult); return; }
    if (d.lgRecheck) {
      $('lgCAt').value = d.lgRecheck.replace(' ', 'T').slice(0, 16);
      runComplaint();
      return;
    }
    if (d.lgAt) {
      const base = new Date((H ? H.local_now : new Date().toISOString().slice(0, 16)) + ':00Z');
      $('lgCAt').value = new Date(base.getTime() - (+d.lgAt) * 60000).toISOString().slice(0, 16);
    }
  });
  function segOn(attr, v) {
    const key = 'data-' + attr.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
    ROOT.querySelectorAll(`[${key}]`).forEach((b) => b.classList.toggle('active', b.getAttribute(key) === String(v)));
  }

  $('lgForm').addEventListener('submit', (e) => { e.preventDefault(); run(); });
  $('lgQ').addEventListener('input', drawSays);
  /* The box was emptied with its own ✕: back to what is there before a search. */
  $('lgQ').addEventListener('search', () => { if (!$('lgQ').value) { LAST = null; route(''); loadNow(); } });
  $('lgFailed').addEventListener('change', () => { FILTERS.failed = $('lgFailed').checked; rerun(); });
  $('lgCForm').addEventListener('submit', (e) => { e.preventDefault(); runComplaint(); });

  function applyStrings() {
    ROOT.querySelectorAll('[data-lg]').forEach((el) => { el.textContent = t(el.dataset.lg); });
    ROOT.querySelectorAll('[data-lg-ph]').forEach((el) => { el.placeholder = t(el.dataset.lgPh); });
    ROOT.querySelectorAll('[data-lg-w]').forEach((el) => { el.textContent = t('lg.c.w', { n: +el.dataset.lgWin / 60 }); });
    drawHeader();
    drawSays();
    drawRecent();
    if (NOW_ON) drawNow();
    if (LAST && MODE !== 'settings') {
      if (LAST.req.view === 'complaint') drawComplaint(LAST.res, LAST.req, $('lgCOut'));
      else drawResult(LAST.res, LAST.req, $('lgOut'));
    }
    if (SET && MODE === 'settings') { drawSettings(); if (PREVIEW) drawPreview(); }
  }

  /* In the panel: open when the place opens, redraw with the language. */
  let timer = null;
  function opened(hash) {
    if (!H) loadHeader().then(() => { applyStrings(); follow(hash); });
    else { loadHeader(); follow(hash); }
    clearInterval(timer);
    timer = setInterval(() => { if (!ROOT.classList.contains('active') && !STANDALONE) { clearInterval(timer); return; } loadHeader(); if (NOW_ON && !document.hidden) loadNow(); }, 15000);
  }
  document.addEventListener('sd:tab', (e) => {
    if (String(e.detail).split('/')[0] === 'logs') opened(location.hash.slice(1));
  });
  document.addEventListener('sd:redraw', () => { LANG = localStorage.getItem('sd_lang') || LANG; applyStrings(); });
  window.LogsPlace = { parse, says, open: opened };

  if (STANDALONE) {
    /* The logs account's page has no app.js: its own language and theme. */
    const applyLang = () => {
      document.documentElement.lang = LANG;
      document.documentElement.dir = LANG === 'fa' ? 'rtl' : 'ltr';
      document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
      document.querySelectorAll('[data-i18n-title]').forEach((el) => { el.title = t(el.dataset.i18nTitle); });
      document.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.lang === LANG));
      applyStrings();
    };
    document.querySelectorAll('.seg-btn').forEach((b) => b.addEventListener('click', () => {
      LANG = b.dataset.lang;
      localStorage.setItem('sd_lang', LANG);
      applyLang();
    }));
    $('themeBtn').addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
      document.documentElement.dataset.theme = next;
      localStorage.setItem('sd_theme', next);
    });
    applyLang();
    ROOT.classList.add('active');
    opened(location.hash.slice(1) || 'logs');
    window.addEventListener('hashchange', () => follow(location.hash.slice(1)));
  }
})();
