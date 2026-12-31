/* The Logs place (1.8.0): the activity log inside the panel.
 *
 * One implementation for the operator's panel and for the logs account's
 * page: everything is inside this function, so it neither needs app.js nor
 * collides with it; what both pages share (t(), the formatter, esc(), the
 * theme) is common.js's, loaded first. Plain JS, no build step; charts are
 * inline SVG.
 *
 * Times come from the server, already in its time zone. Recent searches are
 * kept in this browser only (its storage), never on the server.
 */
(function () {
  'use strict';
  const B = document.body;
  const ROOT = document.getElementById('tab-logs');
  if (!ROOT) return;
  const STANDALONE = B.classList.contains('activity-page');
  const $ = (id) => document.getElementById(id);

  const STR = {
    'lg.recording': ['Recording', 'در حال ثبت'],
    'lg.notRecording': ['Not recording', 'ثبت نمی‌شود'],
    'lg.stopped': ['Stopped at the limit', 'در حد متوقف شد'],
    'lg.starting': ['Starting', 'در حال شروع'],
    'lg.planned': ['Planned work until %t: %r. Problems are recorded, but no message is sent.',
      'کار برنامه‌ریزی‌شده تا %t: %r. مشکل‌ها ثبت می‌شوند، ولی پیامی فرستاده نمی‌شود.'],
    'lg.noName': ['no name', 'بدون نام'],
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
    'lg.todayArchHint': ['The log\'s day before this one was archived early, to stay under the size limit, and an archived day does not count by the hour: these numbers start at midnight UTC, %t in this server\'s time.',
      'روز قبلی لاگ زودتر بایگانی شده تا لاگ زیر حد اندازه بماند، و روز بایگانی ساعت‌به‌ساعت نمی‌شمرد: این عددها از نیمه‌شب UTC شروع می‌شوند، %t به وقت این سرور.'],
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
    'lg.says.user': ['Rows of the user %v, of each address only while it was theirs', 'ردیف‌های کاربر %v، از هر آدرس فقط در زمانی که مال خودش بوده'],
    'lg.userIps': ['Addresses this user had', 'آدرس‌هایی که این کاربر داشته'],
    'lg.userMore': ['There are more of them: only the newest are searched. Choose a shorter time.', 'بیشتر از این‌هاست: فقط تازه‌ترین‌ها جست‌وجو شده. بازهٔ کوتاه‌تری انتخاب کن.'],
    'lg.userNoIp': ['This user had no address in this time. Choose a longer time. If there is a second server, look there too.',
      'این کاربر در این زمان آدرسی نداشته. بازهٔ بلندتری انتخاب کن. اگر سرور دومی هست، آنجا را هم ببین.'],
    'lg.qFirst': ['A user, an address or a name. Add a time to check a moment.', 'یک کاربر، یک آدرس یا یک نام. با یک زمان، یک لحظه را بررسی کن.'],
    'lg.says.rowsOf': ['What %v did with %w', 'کارهای %v با %w'],
    'lg.usersOf': ['Users', 'کاربران'],
    'lg.nowUsers': ['Today\'s busiest users', 'پرکارترین کاربران امروز'],
    'lg.topUsers': ['Busiest users', 'پرکارترین کاربران'],
    'lg.c.introUser': ['Give the user, or an address, and roughly when it went wrong.', 'کاربر، یا یک آدرس، و زمان تقریبی مشکل را بده.'],
    'lg.c.user': ['User or IP', 'کاربر یا آی‌پی'],
    'lg.profileUser': ['Profile of the user', 'پروفایل کاربر'],
    'col.user': ['user', 'کاربر'],
    'lg.qUser': ['An address, a name, or a user (user:name). Add a time to check a moment.', 'یک آدرس، یک نام، یا یک کاربر (کاربر:نام). با یک زمان، یک لحظه را بررسی کن.'],
    'col.until': ['Until', 'تا'],
    'col.since': ['Since', 'از'],
    'lg.stillOn': ['now', 'الان'],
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
    'lg.f.ours': ['Through us', 'از طریق ما'],
    'lg.f.upstream': ['Direct', 'مستقیم'],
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
    'lg.t.upIps': ['Answered with the site\'s own', 'جواب با آدرس خود سایت'],
    'lg.heat': ['When it was active', 'کی فعال بوده'],
    'lg.heatHint': ['Each square is one hour; darker is busier; a red mark means something failed in that hour.', 'هر خانه یک ساعت است؛ تیره‌تر یعنی شلوغ‌تر؛ علامت قرمز یعنی در آن ساعت چیزی ناموفق بوده.'],
    'lg.less': ['less', 'کم'],
    'lg.more': ['more', 'زیاد'],
    'lg.namesOf': ['Names it used', 'نام‌هایی که استفاده کرده'],
    'lg.sites': ['Sites', 'سایت‌ها'],
    'lg.ipsOf': ['Addresses that used it', 'آدرس‌هایی که استفاده کرده‌اند'],
    'lg.timeline': ['Addresses per hour', 'آدرس در هر ساعت'],
    'lg.timelineDay': ['Addresses per day', 'آدرس در هر روز'],
    'lg.least': ['At least: each day and each server counts for itself', 'دست‌کم: هر روز و هر سرور جدا می‌شمارد'],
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
    'lg.cmp.title': ['Only this user, or everybody?', 'فقط همین کاربر، یا همه؟'],
    'lg.cmp.titleIp': ['Only this address, or everybody?', 'فقط همین آدرس، یا همه؟'],
    'lg.cmp.only': ['Only this user', 'فقط همین کاربر'],
    'lg.cmp.onlyIp': ['Only this address', 'فقط همین آدرس'],
    'lg.cmp.all': ['Everybody', 'همه'],
    'lg.cmp.none': ['Little fails here', 'اینجا خطای زیادی نیست'],
    'lg.cmp.few': ['Too few connections to say', 'اتصال کمتر از آن است که بشود گفت'],
    'lg.cmp.unknown': ['Not known for so long ago', 'برای این زمان معلوم نیست'],
    'lg.cmp.mine': ['This user: %p of %n failed.', 'این کاربر: %p از %n اتصال ناموفق.'],
    'lg.cmp.mineIp': ['This address: %p of %n failed.', 'این آدرس: %p از %n اتصال ناموفق.'],
    'lg.cmp.mineNo': ['No connection of this one in that time.', 'در این بازه اتصالی از او نیست.'],
    'lg.cmp.others': ['Everybody else: %p of %n.', 'بقیه: %p از %n.'],
    'lg.cmp.othersNo': ['Nobody else had a connection.', 'کس دیگری اتصالی نداشت.'],
    'lg.cmp.gone': ['The others: not kept for so long.', 'بقیه: برای این زمان دیگر نگه داشته نشده.'],
    'lg.cmp.why': ['Connections through the proxy in the same time. Those that were opened and never used are counted on neither side. The others are counted in whole five minutes.',
      'اتصال‌های پروکسی در همین بازه. اتصالی که باز شده و استفاده نشده در هیچ طرف شمرده نمی‌شود. بقیه در پنج دقیقه‌های کامل شمرده می‌شوند.'],
    'lg.c.games': ['The games of this one, in this time', 'بازی‌های همین کاربر، در این بازه'],
    'lg.csv': ['Export CSV', 'خروجی CSV'],
    'lg.copy': ['Copy this row', 'کپی این ردیف'],
    'lg.watch': ['Watch live', 'تماشای زنده'],
    'lg.checkThis': ['Check a complaint', 'بررسی شکایت'],
    'lg.probe': ['Probe it', 'بسنج'],
    'lg.lookup': ['Look it up', 'جست‌وجوی نام'],
    'lg.addList': ['Add to the list…', 'افزودن به فهرست…'],
    'lg.profile': ['Profile', 'نما'],
    'lg.b.ours': ['through us', 'از طریق ما'],
    'lg.b.upstream': ['direct', 'مستقیم'],
    'lg.b.both': ['both', 'هر دو'],
    'lg.b.conn': ['connections', 'اتصال'],
    'lg.c.ip': ['Address', 'آدرس'],
    'lg.c.when': ['About when', 'حدوداً کی'],
    'lg.c.now': ['now', 'الان'],
    'lg.c.m30': ['30 min ago', '۳۰ دقیقه پیش'],
    'lg.c.h1': ['1 hour ago', '۱ ساعت پیش'],
    'lg.c.stripLabel': ['%n moments with activity, %b of them with a failure', '%n لحظه با فعالیت، %b تای آن با خطا'],
    'lg.g.place': ['Logs', 'لاگ‌ها'],
    'lg.g.range': ['Which time', 'کدام بازهٔ زمانی'],
    'lg.g.kind': ['Which rows', 'کدام ردیف‌ها'],
    'lg.g.side': ['Answered by', 'جواب از'],
    'lg.g.modes': ['Parts of Logs', 'بخش‌های لاگ'],
    'lg.c.window': ['Look', 'بازه'],
    'lg.c.w': ['±%n min', '±%n دقیقه'],
    'lg.c.site': ['Site (if known)', 'سایت (اگر معلوم است)'],
    'lg.c.go': ['Check', 'بررسی'],
    'lg.c.intro': ['Give the user\'s address and roughly when it went wrong.', 'آدرس کاربر و زمان تقریبی مشکل را بده.'],
    'lg.c.help': ['The log then says what their device asked, how it was answered, and what failed.', 'بعد لاگ می‌گوید دستگاهش چه پرسید، چه جوابی گرفت و چه چیزی ناموفق بود.'],
    'lg.c.found': ['What the log says', 'آن‌چه لاگ می‌گوید'],
    'lg.c.strip': ['%r · each mark is a DNS answer or a connection', '%r · هر علامت یک جواب DNS یا یک اتصال است'],
    'lg.c.reported': ['reported', 'گزارش‌شده'],
    'lg.c.lane.dns': ['DNS', 'DNS'],
    'lg.c.lane.conn': ['Conn.', 'اتصال'],
    'lg.c.lastBefore': ['Last seen before: %t', 'آخرین بار پیش از آن: %t'],
    'lg.c.firstAfter': ['First seen after: %t', 'اولین بار پس از آن: %t'],
    'lg.c.notToday': ['Not seen at all within 12 hours of it.', 'در ۱۲ ساعت اطراف آن اصلاً دیده نشده.'],
    'lg.c.legend.ours': ['answered with our address', 'جواب با آدرس ما'],
    'lg.c.legend.up': ['answered with the site\'s own address', 'جواب با آدرس خود سایت'],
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
    'lg.s.hotShort': ['Quicker to search; each takes about twice the disk of an archived day.', 'جست‌وجویشان سریع‌تر است؛ هر کدام حدود دو برابر یک روز بایگانی‌شده جا می‌گیرد.'],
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
    'lg.s.archNow': ['%n fast days would be archived, one at a time.', '%n روز سریع بایگانی می‌شود، یکی‌یکی.'],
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
    'lg.s.daysHint': ['An archived day is one gzip file of tab-separated text; zcat reads it anywhere. Every download is recorded.', 'هر روز بایگانی یک فایل gzip از متن جداشده با تب است؛ zcat همه‌جا آن را می‌خواند. هر دانلود ثبت می‌شود.'],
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
    'lg.c.before': ['%n of these connections began before this window and were still on in it: they are at the time they began. One that went on for more than %h hours after the window is not found here.',
      '%n تا از این اتصال‌ها پیش از این بازه شروع شده‌اند و در آن هنوز برقرار بوده‌اند: با زمان شروعشان آمده‌اند. اتصالی که بیش از %h ساعت پس از بازه ادامه داشته این‌جا پیدا نمی‌شود.'],
    'lg.todayUnread': ['Not all of it: the log file of %d could not be read.', 'همه‌اش نیست: فایل لاگ %d خوانده نشد.'],
    'lg.countsAll': ['The numbers are not filtered. The filter picks the addresses, those with at least one such answer or connection, and shows everything they did; the names and the chart count every address.',
      'عددها فیلتر نشده‌اند. فیلتر آدرس‌ها را انتخاب می‌کند، آن‌هایی که دست‌کم یک جواب یا اتصال این‌چنینی داشته‌اند، و همهٔ کارهایشان را نشان می‌دهد؛ نام‌ها و نمودار همهٔ آدرس‌ها را می‌شمارند.'],
    'lg.lost': ['Lost', 'از دست رفته'],
    'lg.lostVal': ['%k answers dropped by the kernel, %m rows over memory or not written, %l late, %n while recording was stopped at its limit (since the recorder started)',
      '%k جواب را کرنل دور ریخت، %m ردیف بیش از حافظه یا نوشته‌نشده، %l دیررس، %n وقتی ثبت در حدش متوقف بود (از شروع ضبط‌کننده)'],
    'act.theme': ['Light or dark', 'روشن یا تیره'],
    'act.signout': ['Sign out', 'خروج'],
    'act.title': ['Logs', 'لاگ‌ها'],
    /* 1.9.2: words that were English in the Persian page too */
    'lg.noSni': ['%n without a site name', '%n بدون نام سایت'],
    'lg.noSniName': ['(no site name)', '(بدون نام سایت)'],
    'lg.res.noSni': ['no site name (SNI)', 'بدون نام سایت (SNI)'],
    'lg.res.unused': ['opened, never used', 'باز شد، استفاده نشد'],
    'lg.res.unusedWhy': ['Browsers open connections in advance, and some they never use. No name and no data came on this one: nothing failed.',
      'مرورگرها از پیش اتصال باز می‌کنند و بعضی را هرگز استفاده نمی‌کنند. روی این یکی نه نامی آمد و نه داده‌ای: چیزی خراب نشده.'],
    'lg.unusedN': ['and %n opened, never used', 'و %n که باز شد و استفاده نشد'],
    'lg.connFailed': ['%n connections', '%n اتصال'],
    'lg.dnsFailed': ['%n DNS answers', '%n جواب DNS'],
    'lg.c.moreNames': ['%n more', '%n نام دیگر'],
    'lg.res.noOrigin': ['could not reach the site', 'به سایت نرسید'],
    'lg.copied': ['Copied', 'کپی شد'],
    /* 1.9.6: fields without words beside them */
    'lg.s.unsure': ['No answer came, so it is not known whether this was changed. The settings are read again; this page follows in a few seconds.',
      'جوابی نرسید، پس معلوم نیست تغییر انجام شد یا نه. تنظیمات دوباره خوانده می‌شود؛ این صفحه چند ثانیه بعد به‌روز می‌شود.'],
    'lg.from': ['From', 'از'],
    'lg.to': ['To', 'تا'],
    'lg.byMinute': ['DNS answers are counted by the minute', 'جواب‌های DNS به دقیقه شمرده می‌شوند'],
  };

  const t = translator(STR);
  let H = null;          // the header
  let MODE = 'search';
  let RANGE = 'today';
  let FILTERS = { kind: 'all', side: 'all', failed: false };
  /* The two views, each with its own memory, so that nothing in one acts on
     what the other shows. `req` and `res`: what is on the screen; `job`: the
     search it waits for; `error`: why there is none; `day`: the server's day
     when it was asked; `route`: its address. `draw(res)` returns its HTML. */
  const newView = (out, draw) => ({ out, draw, slot: `lg ${out}`, req: null, res: null, job: null, error: null, day: '', route: '' });
  const SEARCH = newView('lgOut', resultHtml);
  const COMPLAINT = newView('lgCOut', complaintHtml);
  let PICKED = null;     // a third one: the rows of a name (`name`) picked in a profile, under it
  let SET = null;        // the settings, for the operator
  let PREVIEW = null;

  const mono = (s) => `<span class="mono" dir="ltr">${esc(s)}</span>`;
  /* A connection that named no site: its rows are under this name. */
  const NO_SNI = '(no SNI)';
  const nameOf = (n) => (n === NO_SNI ? t('lg.noSniName') : n);

  /* ================= what the box means ================= */
  const V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const V6 = /^[0-9a-f]*:[0-9a-f:.]*$/i;
  const NAME = /^(\*\.|\.)?([a-z0-9_-]+\.)+[a-z][a-z0-9-]*\.?$/i;
  /* A time as the page shows one anywhere: 14:20, 14:20:05; the seconds are
     read over, for the log is searched by the minute. */
  const CLOCK = '(?:[01]?\\d|2[0-3])[:.][0-5]\\d(?:[:.][0-5]\\d(?:\\.\\d+)?)?';
  const TIME = new RegExp(`^${CLOCK}$`);
  const TIMES = new RegExp(`^(${CLOCK})[-–](${CLOCK})$`);
  const DAY = /^\d{4}-\d{2}-\d{2}$/;
  const pad = (n) => String(n).padStart(2, '0');
  const MONTH = new Map(FMT.months.flatMap(([en, fa], i) => [[en.toLowerCase(), i + 1], [fa, i + 1]]));

  /** What was pasted, as it would be typed: without the marks of direction
      that a copied cell carries, with Latin digits, and a day in words
      ("21 Dec 2026", or without the year: the last such day) as 2026-12-21. */
  const unmarked = (text) => String(text || '').replace(/[\u200b\u200e\u200f\u061c\u202a-\u202e\u2066-\u2069\ufeff]/g, '').trim();
  function plainText(text, now) {
    return unmarked(text)
      .replace(/[۰-۹]/g, (c) => c.charCodeAt(0) - 0x6f0).replace(/[٠-٩]/g, (c) => c.charCodeAt(0) - 0x660)
      .replace(/[،,]+/g, ' ')
      .replace(/(^|\s)(\d{4})\/(\d\d?)\/(\d\d?)(?=\s|$)/g, (all, sp, y, m, d) => `${sp}${y}-${pad(m)}-${pad(d)}`)
      .replace(/(\d{4}-\d\d-\d\d)T(?=\d)/g, '$1 ')
      .replace(/(^|\s)(\d{1,2})\s+([^\s\d.:-]+)(?=\s|$)(?:\s+(\d{4})(?=\s|$))?/g, (all, sp, d, name, year) => {
        const m = MONTH.get(name.toLowerCase());
        if (!m || +d < 1 || +d > 31) return all;
        const md = `-${pad(m)}-${pad(d)}`, y = +(now || serverToday()).slice(0, 4);
        return `${sp}${year || (y + md > (now || serverToday()).slice(0, 10) ? y - 1 : y)}${md}`;
      }).trim();
  }

  /** What the words of a plain text are; those that are nothing in `bad`. */
  function scan(plain) {
    const out = { ip: '', domain: '', times: [], day: '', yesterday: false, bad: [] };
    const words = plain.split(/\s+/).filter(Boolean);
    let day = '';         // the last one named: the times after it are of it
    for (const w of words) {
      const low = w.toLowerCase();
      if (low === 'yesterday' || low === 'دیروز') { out.yesterday = true; continue; }
      if (low === 'today' || low === 'امروز') continue;
      const range = w.match(TIMES);
      if (range) { out.times.push({ hm: range[1], day }, { hm: range[2], day }); continue; }
      if (DAY.test(w)) { day = w; out.day = out.day || w; continue; }
      if (TIME.test(w)) { out.times.push({ hm: w, day }); continue; }
      if (w === '-' || w === '–' || w === 'to' || w === 'تا') continue;
      if (V4.test(w) || (V6.test(w) && w.length > 2 && (w.includes('::') || w.split(':').length > 6))) {
        if (!out.ip) { out.ip = w.toLowerCase(); continue; }
      }
      if (NAME.test(w) && !out.domain) { out.domain = low.replace(/^\*?\./, '').replace(/\.$/, ''); continue; }
      out.bad.push(w);
    }
    return out;
  }
  /** The time in a hover text of the page's own: "21 Dec, 22:00 – 23:00
      (still filling)", "2026-12-21 22:36:29 · 2.9 h ago · ...", "Dashboard
      was off 14:02 – 14:20, not measured". One or two words that are nothing
      are a typo, and refused: they may have been meant as a name. */
  function timeInside(plain) {
    let s = plain.replace(/\([^()\d]*\)/g, ' '), timed = false;
    if (s.includes('·')) {
      s = s.split('·').filter((part) => {
        const r = scan(part), when = r.times.length || r.day;
        if (r.bad.length || (when && timed)) return false;
        timed = timed || !!when;
        return true;
      }).join(' ');
    }
    const r = scan(s);
    /* Where users are looked for, several words may be one: only what has the
       signs of such a text between its words is one. */
    if (whoFirst() && !/[·,،(]/.test(plain)) return r;
    if (r.times.length && r.bad.length >= 3 && r.bad.every((w) => /^(\p{L}[\p{L}\u200c’']*|\d+)$/u.test(w))) r.bad = [];
    return r;
  }

  /** Read the box. `now` is the server's local time, "YYYY-MM-DDTHH:MM". */
  function parse(text, now) {
    const named = NAMES && unmarked(text).match(NAMED);
    if (named) return { view: 'user', user: named[1].trim() };
    const plain = plainText(text, now);
    let out = scan(plain);
    if (out.bad.length) {
      const inside = timeInside(plain);
      if (!inside.bad.length && inside.times.length) out = inside;
    }
    const at = (time) => {
      const m = time.hm.match(/^(\d{1,2})[:.](\d{2})/);
      let d = time.day || out.day || (now ? now.slice(0, 10) : '');
      if (out.yesterday && !out.day && now) {
        const x = new Date(now.slice(0, 10) + 'T12:00:00Z');
        x.setUTCDate(x.getUTCDate() - 1);
        d = x.toISOString().slice(0, 10);
      }
      return `${d}T${pad(+m[1])}:${m[2]}`;
    };
    let q;
    /* One word that is nothing else is a user, where users are known. */
    if (NAMES && out.bad.length === 1 && unmarked(text) === out.bad[0]) {
      return { view: 'user', user: out.bad[0] };
    }
    /* While users are shown, what is nothing else together: a user, also one
       of several words, and with a time, a day or a name beside it. */
    const user = whoFirst() && !out.ip && out.bad.length ? out.bad.join(' ') : '';
    if (user && out.times.length === 1) {
      q = { view: 'complaint', user, site: out.domain, at: at(out.times[0]) };
    } else if (user && !out.times.length) {
      q = { view: 'user', user: out.domain || out.day || out.yesterday ? user : unmarked(text), ...(out.domain ? { domain: out.domain } : {}) };
    } else if ((out.bad.length && !user) || (!user && !out.ip && !out.domain && !out.times.length)) {
      q = { view: null, bad: out.bad };
    } else if (out.ip && out.times.length) {
      q = { view: 'complaint', ip: out.ip, site: out.domain, at: at(out.times[0]) };
    } else if (out.times.length >= 2) {
      const from = at(out.times[0]);
      let to = at(out.times[1]);
      /* 23:50-00:10 goes over midnight, unless both days are named. */
      if (to < from && out.times[1].day === out.times[0].day) to = dayAfter(to.slice(0, 10), 1) + to.slice(10);
      q = { view: user ? 'user' : 'slice', domain: out.domain, range: 'custom', from, to, ...(user ? { user } : {}) };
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
    /* A range of times is one left-to-right piece: a Persian line would
       show its two ends, and each day and time, the wrong way round. */
    const when = q.range === 'custom' ? ltr(`${q.from.replace('T', ' ')} – ${q.to.replace('T', ' ')}`) : rangeWord(q.range || RANGE);
    switch (q.view) {
      case 'ip': return t('lg.says.ip', { v: v(q.ip) }) + ` · ${esc(when)}`;
      case 'user': return (q.domain ? t('lg.says.rowsOf', { v: `<b>${whoName(q.user)}</b>`, w: v(q.domain) })
        : t('lg.says.user', { v: `<b>${whoName(q.user)}</b>` })) + ` · ${esc(when)}`;
      case 'domain': return t('lg.says.domain', { v: v(q.domain) }) + ` · ${esc(when)}`;
      case 'rows': return t('lg.says.rows', { v: v(q.ip), w: v(q.domain) }) + ` · ${esc(when)}`;
      case 'slice': return t('lg.says.slice', { a: mono(q.from.replace('T', ' ')), b: mono(q.to.replace('T', ' ')) });
      case 'complaint': return t('lg.says.complaint', { v: q.user ? `<b>${whoName(q.user)}</b>` : v(q.ip), a: mono(q.at.replace('T', ' ')) }) +
        (q.site ? ` · ${mono(q.site)}` : '');
      default: return '';
    }
  }

  /* ================= recent searches: this browser only ================= */
  const RECENT_KEY = `sd_logs_recent:${B.dataset.serverName || ''}`;
  function recent() {
    try { return JSON.parse(prefs.get(RECENT_KEY) || '[]').slice(0, 8); } catch (e) { return []; }
  }
  function remember(text) {
    const r = recent().filter((x) => x !== text);
    r.unshift(text);
    prefs.set(RECENT_KEY, JSON.stringify(r.slice(0, 8)));
  }

  const qHint = () => (whoFirst() ? t('lg.qFirst') : t(NAMES ? 'lg.qUser' : 'lg.q'));

  /* ================= the header ================= */
  async function loadHeader() {
    try {
      H = await api('/api/activity/header');
      setNames(H.names);
      $('lgQ').placeholder = qHint();
    } catch (e) {
      if (!H) patch($('lgHead'), stateHtml('error', e.message));
      else patch($('lgProblems'), stateHtml('error', e.message));     // what it said last stays
      return;
    }
    drawHeader();
    if (H.role !== 'operator') $('lgModeSettings').classList.add('hidden');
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
        width="${Math.max(1, bw - 2).toFixed(1)}" height="${bh.toFixed(1)}" rx="1"><title>${esc(s.day)} · ${esc(bytes(s.bytes))} · ${esc(t(s.kind === 'archive' ? 'lg.archived' : 'lg.fast'))}</title></rect>`;
    }).join('');
    return `<svg class="lg-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img"
      aria-label="${esc(t('lg.sizes'))}">${bars}</svg>`;
  }

  let LAST_BEAT = 0;
  function drawHeader() {
    if (!H) return;
    if (STANDALONE) {
      const w = H.planned, box = $('plannedBanner');
      box.className = w ? 'banner note' : 'banner hidden';
      patch(box, w ? t('lg.planned', { t: esc(shortTime(fullTime(w.until, false))), r: `<bdi>${esc(w.reason)}</bdi>` }) : '');
    }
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
        <div><b>${esc(t('lg.gap', { d: dayWords(H.gap.date) }))}</b></div>
        <button class="ghost end" data-lg-gap="1">${t('lg.gapOk')}</button></div>` : '';
    patch($('lgProblems'), gap + probs);
    /* Whose day the numbers are of: the server's (from tomorrow on, always),
       or, for a file begun by an older version, the log's UTC day. */
    const since = mono(digits(td.since || '00:00'));
    const zone = mono(digits(td.zone || ''));
    const dayLabel = td.basis === 'log' ? t('lg.todayLog', { t: since })
      : td.early ? t('lg.todayEarly', { t: since }) : t('lg.today');
    const dayHint = td.basis === 'log' && td.why === 'archived' ? t('lg.todayArchHint', { t: since })
      : td.basis === 'log' ? t('lg.todayLogHint', { t: since })
      : td.early ? t('lg.todayEarlyHint', { t: since, z: zone }) : t('lg.todayHint', { z: zone });
    const counted = (n) => (td.whole === false ? `<span title="${esc(t('lg.counting'))}">…</span>` : compact(n || 0));
    /* What stands here is of this server alone, also with "Both". */
    patch($('lgHead'), `${bothOn() ? `<p class="meta lg-only">${esc(bothWord('hereTip', { a: ltr(hereName()) }))}</p>` : ''}
      <div class="lg-blk lg-state lv-${lv}">
        <div class="lg-big"><span class="dot ${lv === 'ok' ? 'live' : lv}"></span>${esc(stateWord())}
          ${isOp ? `<button class="lg-switch ${H.enabled ? 'on' : ''}" data-lg-mode="settings" role="switch"
            aria-checked="${H.enabled}" title="${esc(t(H.enabled ? 'lg.s.switchOff' : 'lg.s.switchOn'))}"><i></i></button>` : ''}</div>
        ${H.interfaces.length ? `<div class="lg-line">${t('lg.on', { i: `<b>${mono(H.interfaces.join(', '))}</b>` })}
          ${helpButton('lgWhy')}</div>
          ${helpText('lgWhy', foundFrom())}` : ''}
        <dl class="lg-kv">
          <dt>${t('lg.lastAnswer')}</dt><dd>${H.last_answer ? t('lg.ago', { s: span(now - H.last_answer) }) : t('lg.never')}</dd>
          <dt>${t('lg.heartbeat')}</dt><dd>${H.heartbeat ? t('lg.ago', { s: span(Math.max(0, now - H.heartbeat)) }) : t('lg.never')}</dd>
          ${isOp && H.losses && H.losses.any ? `<dt>${t('lg.lost')}</dt><dd class="${H.losses.warn ? 'bad' : ''}">${t('lg.lostVal', { k: num(H.losses.kernel_drops), m: num(H.losses.dropped + (H.losses.unwritten || 0)), l: num(H.losses.late), n: num(H.losses.not_kept || 0) })}</dd>` : ''}
        </dl>
      </div>
      <div class="lg-blk lg-today">
        <div class="lg-label"><span>${dayLabel}</span>
          ${helpButton('lgDayWhy')}</div>
        ${helpText('lgDayWhy', dayHint)}
        ${td.unread ? `<p class="meta"><b>${t('lg.todayUnread', { d: mono(td.unread) })}</b></p>` : ''}
        <div class="lg-nums">
          <div><b>${counted(td.answers)}</b><span>${t('lg.answers')}</span></div>
          <div><b>${counted(td.conns)}</b><span>${t('lg.conns')}</span></div>
          <div><b>${compact(td.ips || 0)}</b><span>${t('lg.ips')}</span></div>
          <div><b>${compact(td.names || 0)}</b><span>${t('lg.names')}</span></div>
        </div>
      </div>
      <div class="lg-blk lg-disk">
        <div class="lg-label">${t('lg.disk')}</div>
        <svg class="lg-gauge lv-${gaugeLv}" viewBox="0 0 100 8" preserveAspectRatio="none" role="meter" aria-label="${esc(t('lg.disk'))}"
          aria-valuenow="${Math.round(pct)}" aria-valuemin="0" aria-valuemax="100"><rect class="lg-track" width="100" height="8" rx="4"/>
          ${pct > 0 ? `<rect class="lg-fill" x="${LANG === 'fa' ? (100 - Math.max(pct, 2)).toFixed(2) : 0}" width="${Math.max(pct, 2).toFixed(2)}" height="8" rx="4"/>` : ''}</svg>
        <div class="lg-line"><b>${bytes(d.used)}</b> ${d.limit ? t('lg.ofLimit', { l: bytes(d.limit) }) : `· ${t('lg.noLimit')}`}</div>
        <div class="meta">${t('lg.free', { f: bytes(d.free) })}${H.rate.hot ? ' · ' + t('lg.perDay', { s: bytes(H.rate.hot) }) : ''}</div>
        ${future ? `<div class="meta">${esc(future)}</div>` : ''}
      </div>
      <div class="lg-blk lg-sizes">
        <div class="lg-label">${t('lg.sizes')} <span class="meta">${t('lg.r.30d')}</span></div>
        ${sizesChart(H.sizes || [], 300, 56)}
        <div class="legend"><span><i class="sw lg-sw-hot"></i>${t('lg.fast')}: ${num(H.kept.hot)}</span>
          <span><i class="sw lg-sw-arch"></i>${t('lg.archived')}: ${num(H.kept.archived)}</span></div>
      </div>`);
    /* A beat of its light for each time something new was recorded. */
    if (H.last_answer && LAST_BEAT && H.last_answer > LAST_BEAT) beat($('lgHead').querySelector('.lg-state .dot'));
    LAST_BEAT = H.last_answer;
  }

  /* ================= modes ================= */
  function setMode(m, push) {
    if (m === 'settings' && H && H.role !== 'operator') m = 'search';
    const was = MODE;
    MODE = m;
    document.querySelectorAll('[data-lg-mode-btn]').forEach((b) => {
      const on = b.dataset.lgModeBtn === m;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', String(on));
    });
    if (m !== was) once($({ search: 'lgSearchView', complaint: 'lgComplaintView', settings: 'lgSettingsView' }[m]), 'arrive', 220);
    $('lgSearchView').classList.toggle('hidden', m !== 'search');
    $('lgComplaintView').classList.toggle('hidden', m !== 'complaint');
    $('lgSettingsView').classList.toggle('hidden', m !== 'settings');
    if (m === 'settings') loadSettings();
    if (m === 'complaint' && !$('lgCAt').value && H) $('lgCAt').value = H.local_now;
    /* The address is that of what this view shows. */
    if (push) route({ search: SEARCH.route, complaint: COMPLAINT.route || m }[m] ?? m);
  }

  function route(r) {
    const h = 'logs' + (r ? '/' + r : '');
    if (location.hash.slice(1) !== h) history.replaceState(null, '', '#' + h);
  }

  /** #logs/ip/192.0.2.10?r=7d (or r=custom&from=2026-12-05T14:00&to=...),
      #logs/domain/example.com?kind=dns&side=ours&failed=1,
      #logs/complaint/192.0.2.10/2026-12-05T14:20?w=600, #logs/settings */
  const MOMENT = /^\d{4}-\d\d-\d\dT\d\d:\d\d$/;
  function setFilters(f) {
    FILTERS = f;
    segOn('lgKind', f.kind);
    segOn('lgSide', f.side);
    $('lgFailed').checked = f.failed;
  }

  function follow(hash) {
    const [path, qs] = String(hash || '').split('?');
    const parts = path.split('/').slice(1).map(decodeURIComponent);
    const params = new URLSearchParams(qs || '');
    if (RANGE_KEY[params.get('r')]) setRange(params.get('r'));
    const [what, a, b] = parts;
    if (what === 'settings' && H && H.role !== 'operator') {
      /* The logs account has no settings: the search, as before a search. */
      setMode('search');
      nowIfIdle();
      return;
    }
    if (what === 'settings') { setMode('settings'); return; }
    if (what === 'complaint') {
      setMode('complaint');
      /* How far around: a bar of a chart says so itself. */
      if (['300', '600', '1800'].includes(params.get('w'))) segOn('lgWin', params.get('w'));
      const put = () => { $('lgCIp').value = whoFirst() && userOf(a) ? inForm(userOf(a)) : a; };
      if (a) put();
      if (b) $('lgCAt').value = b;
      if (a) $('lgCSite').value = params.get('site') || '';
      /* Whether a word may be a user is known with the header. */
      if (a && b) { if (NAMES || !NAMED.test(a)) runComplaint(); else loadHeader().then(() => { put(); runComplaint(); }); }
      /* "Around now" with the address alone: now is the server's time,
         read fresh (the page may have been left open for hours). */
      else if (a) {
        loadHeader().then(() => {
          if (!H) return;
          put();
          $('lgCAt').value = H.local_now;
          runComplaint();
        });
      }
      return;
    }
    setMode('search');
    /* An address, a name, or anything else the box understands: a time slice,
       an address and a name. */
    if ((what === 'ip' || what === 'domain' || what === 'q' || what === 'user') && a) {
      /* The address says all of the question, also what is not in it: today,
         and no filter. What was chosen here before is not taken over. */
      const one = (key, of) => (of.includes(params.get(key)) ? params.get(key) : of[0]);
      setRange(one('r', ['today', ...Object.keys(RANGE_KEY)]));
      if (RANGE === 'custom') {
        $('lgFrom').value = MOMENT.test(params.get('from')) ? params.get('from') : '';
        $('lgTo').value = MOMENT.test(params.get('to')) ? params.get('to') : '';
      }
      setFilters({ kind: one('kind', ['all', 'dns', 'conn']), side: one('side', ['all', 'ours', 'upstream']), failed: params.get('failed') === '1' });
      $('lgQ').value = what === 'user' ? asked(a) : a;
      /* Whether there are names is known with the header. */
      const go = () => { drawSays(); run(); };
      if (what === 'user' && !NAMES) loadHeader().then(go); else go();
    }
    if (!what) nowIfIdle();
  }

  /* ================= search ================= */
  const RANGE_KEY = { '1h': 'lg.r.1h', today: 'lg.r.today', yesterday: 'lg.r.yesterday', '7d': 'lg.r.7d',
    '30d': 'lg.r.30d', custom: 'lg.r.custom' };
  const rangeWord = (r) => t(RANGE_KEY[r] || 'lg.r.today');
  function setRange(r) {
    RANGE = r;
    segOn('lgRange', r);
    $('lgCustom').classList.toggle('hidden', r !== 'custom');
  }

  /** A user as the box takes one: with the word before it where the name alone
      would mean something else. */
  function asked(user) {
    const q = whoFirst() ? parse(user, H && H.local_now) : {};
    return q.view === 'user' && q.user === user ? user : `user:${user}`;
  }
  /** The same for the form of a complaint, which has a field for it alone. */
  const inForm = (user) => (userOf(user) === user ? user : `user:${user}`);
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
  let NOW_VIEW = null, NOW_ON = false;
  let NOW_ERROR = null;
  async function loadNow() {
    NOW_ON = true;
    if (!NOW_VIEW) { NOW_ERROR = null; drawNow(); }
    try {
      const put = (got) => { NOW_VIEW = got; if (NOW_ON) drawNow(); };
      NOW_VIEW = await (bothOn() ? bothRead('lg-now', 'logs-now', {}, { tab: 'logs', soon: put, poll: true }) : api('/api/activity/now'));
      NOW_ERROR = null;
    } catch (e) { NOW_VIEW = null; NOW_ERROR = e; }
    if (NOW_ON) drawNow();
  }
  /** The search view was opened: with nothing in it, what is there before a
      search. */
  function nowIfIdle() {
    if (!SEARCH.job && !SEARCH.res && !SEARCH.error) loadNow();
  }

  function drawNow() {
    if (!NOW_VIEW) {
      patch($('lgOut'), NOW_ERROR ? stateHtml('error', errorText(NOW_ERROR)) : `<div class="card">${stateHtml('loading', '', 12)}</div>`);
      return;
    }
    const pick = (kind, v) => `<button class="link mono" dir="ltr" data-lg-${kind}="${esc(v)}">${esc(v)}</button>`;
    const table = (title, name, rows) => `<div class="card"><h2>${title}</h2><table class="t lg-top"><thead><tr>
      <th>${t(name)}</th><th class="num">${t('col.n')}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    const none = (NOW_VIEW.warnings || []).length ? '' : `<div class="card">${stateHtml('empty', t('lg.nowNone'))}</div>`;
    patch($('lgOut'), warnings(NOW_VIEW) + (!NOW_VIEW.rows.length ? none
      : `<div class="split">${whoFirst() && NOW_VIEW.top_users ? table(t('lg.nowUsers'), 'col.user', userRows('now', NOW_VIEW.top_users,
        { ...NOW_VIEW, size: (r) => r.n, cells: (r) => `<td class="num">${num(r.n)}</td>` })) : table(t('lg.nowIps'), 'col.ip', NOW_VIEW.ips.map((e) => `<tr data-row-id="${esc(e.ip)}"><td>${ipOf(e.ip, dayBegan(), NOW, pick('ip', e.ip))}</td>
          <td class="num">${num(e.n)}</td></tr>`).join(''))}
        ${table(t('lg.nowNames'), 'col.name', NOW_VIEW.names.map((e) => `<tr data-row-id="${esc(e.name)}"><td class="name">${pick('domain', e.name)}</td>
          <td class="num">${num(e.n)}</td></tr>`).join(''))}</div>
      <div class="card"><h2>${t('lg.nowRows')}</h2><div class="scroll-x"><table class="t lg-rows">${rowsHead(false, false, NOW_VIEW.rows)}
        <tbody>${NOW_VIEW.rows.map((r) => `<tr data-row-id="${esc([r.server || '', r.when, r.ip, r.kind, r.name, r.type].join(' '))}" class="${failedRow(r) ? 'lg-failrow' : ''}">${rowCells(r, pick)}</tr>`).join('')}</tbody></table></div></div>`));
  }

  /** An address with its user, or the user in its place; `link`: how it is
      written here otherwise. */
  const ipOf = (ip, from, to, link, own) => (whoFirst() && looksLikeIp(ip) ? whoCell(ip, from, to, own) : link + who(ip, from, to));

  function drawSays() {
    const q = parse($('lgQ').value, H && H.local_now);
    $('lgSays').innerHTML = $('lgQ').value.trim() ? (LANG === 'fa' ? '← ' : '→ ') + says(q) : '';
    $('lgSays').classList.toggle('bad', !!$('lgQ').value.trim() && !q.view);
  }

  function drawRecent() {
    const r = recent();
    $('lgRecent').innerHTML = r.length ? `<span class="meta" title="${esc(t('lg.recentHint'))}">${t('lg.recent')}</span>` +
      r.map((x) => `<button class="chip lg-recent mono" dir="ltr" data-lg-recent="${esc(x)}">${esc(x)}</button>`).join('') : '';
  }

  async function run() {
    const req = request();
    if (!req) { drawSays(); return; }
    if (req.view === 'complaint') {
      /* It goes to the other view; the box is again what this one shows. */
      $('lgQ').value = SEARCH.text || '';
      drawSays();
      setMode('complaint');
      fillComplaint(req);
      return runComplaint();
    }
    SEARCH.text = unmarked($('lgQ').value);
    if (SEARCH.text) remember(SEARCH.text);
    drawRecent();
    /* All of the question, so that a reload or Back asks the same. */
    const p = new URLSearchParams(), f = req.filters;
    if (req.view !== 'slice' && req.range !== 'today') p.set('r', req.range);
    if (req.view !== 'slice' && req.range === 'custom') { p.set('from', req.from || ''); p.set('to', req.to || ''); }
    if (f.kind !== 'all') p.set('kind', f.kind);
    if (f.side !== 'all') p.set('side', f.side);
    if (f.failed) p.set('failed', '1');
    SEARCH.route = (req.view === 'ip' ? 'ip/' + encodeURIComponent(req.ip)
      : req.view === 'domain' ? 'domain/' + encodeURIComponent(req.domain)
        : req.view === 'user' && !req.domain ? 'user/' + encodeURIComponent(req.user) : 'q/' + encodeURIComponent(SEARCH.text))
      + (String(p) ? '?' + p : '');
    route(SEARCH.route);
    await search(SEARCH, Object.assign(req, { offset: 0 }));
  }

  const cancelJob = (id) => api(`/api/activity/jobs/${encodeURIComponent(id)}/cancel`, { method: 'POST' }).catch(() => {});
  /* A search the page no longer waits for is stopped on the server too:
     it would go on reading days for nobody. */
  function drop(v) {
    if (!v) return;
    bothDrop(v.slot);
    dropJob(v);
  }
  function dropJob(v) {
    if (!v.job) return;
    v.job.dropped = true;
    if (v.job.id) cancelJob(v.job.id);
    v.job = null;
  }
  /* The range or a filter changed: the search shown (or still running, or
     failed) again with it. A box that says no search is that one's again. */
  function rerun() {
    if (!SEARCH.res && !SEARCH.job && !SEARCH.error) return;
    const q = request();
    if (!q || q.view === 'complaint') { $('lgQ').value = SEARCH.text || ''; drawSays(); }
    run();
  }

  const errorText = (e) => msg(e.said) || e.message;
  const progressText = (job) => t('lg.working', { p: job.progress[1] ? `${num(job.progress[0])}/${num(job.progress[1])}` : '' });
  /** What a view shows now: its search running, why it failed, or what it
      found. */
  function viewHtml(v) {
    if (v.job) {
      return `<div class="state-loading lg-busy" role="status"><span>${progressText(v.job)}</span>
        <button class="ghost" data-lg-stop="1">${t('lg.cancel')}</button></div>`;
    }
    if (v.picks) return userPicks(v.picks, 'data-lg-user');
    if (v.error) return stateHtml('error', errorText(v.error));
    return v.res ? v.draw(v.res) : '';
  }
  function paint(v) {
    if (v.job) patch($(v.out), viewHtml(v)); else $(v.out).innerHTML = viewHtml(v);
    askedFill($(v.out));
  }

  /** Search for `req` in the view `v`, in place of what it shows or waits
      for. The other view, and what it waits for, stay as they are. */
  async function search(v, req, kept) {
    dropJob(v);
    if (v === SEARCH) {
      NOW_ON = false;
      bothDrop('lg-now');
      drop(PICKED);
      PICKED = null;
    }
    const me = { dropped: false, stop: false, id: null, progress: [0, 0] };
    Object.assign(v, { req, res: null, error: null, picks: null, job: me, day: serverToday() });
    paint(v);
    try {
      if (bothOn()) {
        /* This server's part is there at once, and the search goes on for the
           other's: the line under the choice says so, and cancels it. */
        const put = (got) => {
          if (me.dropped) return;
          v.res = kept && !got.profile ? { ...got, profile: kept } : got;
          v.job = null;
          paint(v);
        };
        put(await bothRead(v.slot, 'logs', req, { tab: 'logs', soon: put, tick: (p) => {
          me.progress = p.here || me.progress;
          const at = $(v.out).querySelector('.lg-busy span');
          if (at) at.textContent = progressText(me);
        } }));
        return;
      }
      let j = await api('/api/activity/search', { method: 'POST', body: req });
      /* Replaced, or cancelled, while it was being asked for. */
      if ((me.dropped || me.stop) && !j.done) cancelJob(j.id);
      if (me.dropped) return;
      me.id = j.id;
      while (!j.done) {
        me.progress = j.progress;
        const p = $(v.out).querySelector('.lg-busy span');
        if (p) p.textContent = progressText(me);
        await new Promise((res) => setTimeout(res, 400));
        if (me.dropped) return;
        j = await api(`/api/activity/jobs/${j.id}`);
      }
      if (me.dropped) return;
      if (j.error) throw Object.assign(new Error(msg(j.error)), { said: j.error });
      /* A user's next page: the profile came with the first one. */
      v.res = kept && !j.result.profile ? { ...j.result, profile: kept } : j.result;
    } catch (e) {
      if (me.dropped) return;
      v.error = e;
      /* No user of just that name: which are there? */
      if (req.user && e.status === 400) {
        v.picks = await findUser(req.user, 366).catch(() => null);
        if (me.dropped) return;
        if (v.picks && v.picks.user) v.picks = null;
      }
    }
    v.job = null;
    paint(v);
  }
  /** Cancel: the server answers with what it found until then. */
  function stop(v) {
    if (!v.job) return;
    v.job.stop = true;
    bothStop(BOTH_SLOTS.get(v.slot));
    if (v.job.id) cancelJob(v.job.id);
  }
  /** Which view a button stands in: it acts on what that one shows. */
  function viewOf(el) {
    if (PICKED && el.closest('#lgPicked')) return PICKED;
    return el.closest('#lgComplaintView') ? COMPLAINT : SEARCH;
  }
  const dayAfter = (iso, n) => new Date(Date.parse(iso + 'T12:00:00Z') + n * 86400e3).toISOString().slice(0, 10);
  /** What a view shows, to be asked for again (its rows, its next page, its
      CSV). Left open past midnight, its "today" is still the day it shows. */
  function shownReq(v) {
    /* Of both servers: the question as it was understood, its times fixed. */
    if (v.res && v.res.both) return v.res.both.q;
    const back = { today: 0, yesterday: 1 }[v.req.range];
    if (v.req.view === 'complaint' || back === undefined || v.day === serverToday()) return v.req;
    return Object.assign({}, v.req, { range: 'custom',
      from: dayAfter(v.day, -back) + 'T00:00', to: dayAfter(v.day, 1 - back) + 'T00:00' });
  }

  /** What an answer is without, or counts too much: the server's words. */
  const warnings = (res) => (res.warnings || []).map((w) => `<div class="alert warn">${esc(msg(w))}</div>`).join('');
  function notes(res) {
    const o = [];
    if (res.cancelled) o.push(`<div class="alert warn">${t('lg.cancelled')}</div>`);
    o.push(warnings(res));
    if (res.view === 'domain' && !res.archive_read && res.archived) {
      o.push(`<div class="alert info">${t('lg.skipped', { n: res.archived })}
        <button class="ghost" data-lg-arch="1">${t('lg.readArchive')}</button></div>`);
    } else if (res.archived) o.push(`<p class="meta">${t('lg.archivedDays', { n: res.archived })}</p>`);
    if (res.missing) o.push(`<p class="meta">${t('lg.missingDays', { n: res.missing })}</p>`);
    return o.join('');
  }

  /** Not for support where an admin has switched it off. */
  const csvButton = () => (H && H.export === false ? '' : `<button class="ghost" data-lg-csv>${t('lg.csv')}</button>`);

  /** The first question of every complaint, in one line. */
  function compared(c, ofUser) {
    if (!c) return '';
    const { mine, others } = c;
    const word = !others ? t('lg.cmp.unknown') : { only: ofUser ? t('lg.cmp.only') : t('lg.cmp.onlyIp'), all: t('lg.cmp.all'),
      none: t('lg.cmp.none'), few: t('lg.cmp.few') }[c.verdict];
    const lv = !others ? 'idle' : { only: 'warn', all: 'bad', none: 'ok' }[c.verdict] || 'idle';
    const p = (x) => pct(x.failed / x.conns);
    const said = [!mine.conns ? t('lg.cmp.mineNo') : t(ofUser ? 'lg.cmp.mine' : 'lg.cmp.mineIp', { p: p(mine), n: mine.conns }),
      !others ? t('lg.cmp.gone') : !others.conns ? t('lg.cmp.othersNo') : t('lg.cmp.others', { p: p(others), n: others.conns })].join(' ');
    return `<div class="card lg-compare lv-${lv}" title="${esc(t('lg.cmp.why'))}">
      <span class="meta">${ofUser ? t('lg.cmp.title') : t('lg.cmp.titleIp')}</span> <b>${esc(word)}</b> <span>${esc(said)}</span></div>`;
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
      `<text x="${left + hh * cw + 1}" y="11" class="lg-axis">${digits(pad(hh))}</text>`).join('');
    const labels = days.map((d, i) => `<text x="${left - 6}" y="${top + i * ch + 10}" class="lg-axis" text-anchor="end">${esc(dayWords(d, false))}</text>`).join('');
    const empty = [];
    for (let i = 0; i < days.length; i++) {
      for (let hh = 0; hh < 24; hh++) empty.push(`<rect class="lg-h0" x="${left + hh * cw}" y="${top + i * ch}" width="${cw - 2}" height="${ch - 2}" rx="2"/>`);
    }
    const cells = heat.cells.map(([di, hh, dns, conn, bad]) => {
      const x = left + hh * cw, y = top + di * ch;
      const tip = `${dayWords(days[di])} ${digits(pad(hh) + ':00')} · ${num(dns)} ${t('lg.answers')} · ${num(conn)} ${t('lg.b.conn')}` + (bad ? ` · ${num(bad)} ✕` : '');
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
    if (!top.length) return stateHtml('empty', t('lg.nothing'));
    const max = top[0].n;
    return `<table class="t lg-sites"><tbody>${top.map((x) => `<tr>
      <td class="mono" dir="ltr">${esc(nameOf(x.site))}</td>
      <td class="lg-barcell"><svg viewBox="0 0 100 10" preserveAspectRatio="none" class="lg-sbar">
        <rect class="lg-sb-up" width="${(100 * x.n / max).toFixed(1)}" height="10" rx="2"/>
        <rect class="lg-sb-ours" width="${(100 * Math.min(x.ours, x.n) / max).toFixed(1)}" height="10" rx="2"/></svg></td>
      <td class="num">${compact(x.n)}</td><td class="num">${x.failed ? `<span class="tag bad">${num(x.failed)}</span>` : ''}</td></tr>`).join('')}
      </tbody></table><div class="legend"><span><i class="sw lg-sw-ours"></i>${t('lg.b.ours')}</span><span><i class="sw lg-sw-up"></i>${t('lg.b.upstream')}</span></div>`;
  }

  /** First and last seen, of an address or a name in a profile. */
  const whenCells = (e) => [e.first_when, e.last_when].map((w) => `<td dir="ltr"${timeAttrs(w)}>${esc(shortTime(w))}</td>`).join('');

  function nameRows(res) {
    return res.names.map((e) => `<tr class="${e.failed ? 'lg-failrow' : ''}">
      <td class="name"><button class="link mono" dir="ltr" data-lg-pick="${esc(e.name)}">${esc(nameOf(e.name))}</button></td>
      <td class="num">${num(e.dns)}</td><td class="num">${num(e.conn)}</td>
      <td class="num">${e.down || e.up ? esc(bytes(e.down + e.up)) : ''}</td>
      ${whenCells(e)}
      <td>${badge(e)}</td><td class="num">${e.failed ? `<span class="tag bad">${num(e.failed)}</span>` : ''}</td></tr>`).join('');
  }

  /** What is to be known of these rows: the server's words. */
  const hints = (res) => (res.notes || []).map((n) => `<div class="card"><p class="hint">${esc(msg(n))}</p></div>`).join('');

  /** What an address, or a user, did, but for the title: `p`, its numbers. */
  function profileCards(p, hint) {
    const T = p.totals;
    return tiles([
      [t('lg.t.dns'), compact(T.dns), t('lg.t.ours', { n: compact(T.ours) })],
      [t('lg.t.conn'), compact(T.conn), T.unused ? t('lg.unusedN', { n: num(T.unused) }) : ''],
      [t('lg.t.data'), esc(bytes(T.down + T.up)), `↓ ${esc(bytes(T.down))} · ↑ ${esc(bytes(T.up))}`],
      [t('lg.t.names'), num(T.names), ''],
      [t('lg.t.failed'), num(T.failed), [T.conn_failed && t('lg.connFailed', { n: num(T.conn_failed) }), T.no_sni && t('lg.noSni', { n: num(T.no_sni) }),
        T.dns_failed && t('lg.dnsFailed', { n: num(T.dns_failed) })].filter(Boolean).join(' · '), T.failed ? 'bad' : ''],
    ]) + hint + `<div class="split lg-ipsplit">
        <div class="card"><h2>${t('lg.heat')} ${helpButton('lgHeatWhy')}</h2>
          ${helpText('lgHeatWhy', t('lg.heatHint'))}
          ${heatmap(p.heat)}</div>
        <div class="card"><h2>${t('lg.sites')}</h2>${sites(p.names)}</div></div>
        <div class="card"><h2>${t('lg.namesOf')} <span class="meta">${num(p.names_total)}</span></h2>
          <div class="scroll"><table class="t lg-names"><thead><tr>
          <th>${t('col.name')}</th><th class="num">${t('col.answers')}</th><th class="num">${t('col.conns')}</th>
          <th class="num">${t('col.data')}</th><th>${t('col.first')}</th><th>${t('col.last')}</th><th>${t('col.how')}</th><th class="num">${t('col.failed')}</th>
          </tr></thead><tbody>${nameRows(p)}</tbody></table></div></div>
        <div id="lgPicked">${PICKED ? viewHtml(PICKED) : ''}</div>`;
  }
  /** From the first to the last row. */
  const seen = (T) => (T.first_when ? mono(`${T.first_when} → ${T.last_when}`) : '');

  function resultHtml(res) {
    const o = [notes(res)];
    if (res.view === 'user') {
      const had = res.spans, p = res.profile;
      if (whoFirst()) {
        o.push(`<div class="card lg-title"><h2>${whoTitle(res.user)} <span class="meta">${p ? seen(p.totals) : ''}</span></h2>
          <div class="btn-line end">
          ${STANDALONE ? '' : `<button class="ghost" data-lg-watch="${esc(res.user)}">${t('lg.watch')}</button>`}
          <button class="ghost" data-lg-complain="${esc(`user:${res.user}`)}">${t('lg.checkThis')}</button></div></div>`);
      }
      o.push(`<div class="card"><h2>${whoFirst() ? t('lg.userIps') : `${whoName(res.user)} <span class="meta">${t('lg.userIps')}</span>`}</h2>
        ${!had.length ? `<p class="hint">${t('lg.userNoIp')}</p>` : `<div class="scroll short"><table class="t"><thead><tr>
          <th>${t('col.ip')}</th><th>${t('col.since')}</th><th>${t('col.until')}</th></tr></thead><tbody>${had.map((s) => `<tr>
          <td>${whoFirst() ? whoIp(s.ip) : `<button class="link mono" dir="ltr" data-lg-ip="${esc(s.ip)}">${esc(s.ip)}</button>`}</td>
          <td>${timeSpan(fullTime(s.start))}</td><td>${s.end === null ? t('lg.stillOn') : timeSpan(fullTime(s.end))}</td></tr>`).join('')}</tbody></table></div>`}
        ${res.spans_more ? `<div class="alert warn">${t('lg.userMore')}</div>` : ''}</div>`);
      o.push(askedCard({ user: res.user }, res));
      o.push(compared(res.compare, true), p ? profileCards(p, hints(res)) : hints(res), rowsCard(res, true));
    } else if (res.view === 'ip') {
      o.push(`<div class="card lg-title"><h2>${mono(res.ip)} <span class="meta">${seen(res.totals)}</span></h2>
        <div class="btn-line end">
          ${STANDALONE ? '' : `<button class="ghost" data-lg-watch="${esc(res.ip)}">${t('lg.watch')}</button>`}
          <button class="ghost" data-lg-complain="${esc(res.ip)}">${t('lg.checkThis')}</button>
          ${csvButton()}</div>${whoList(res.ip, res.t0, upTo(res))}</div>`);
      o.push(askedCard({ client_ip: res.ip }, res), compared(res.compare, false), profileCards(res, hints(res)));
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
        [t('lg.t.dns'), compact(T.n), ''],
        [t('lg.t.oursIps'), num(T.ours), t('lg.t.ips')],
        [t('lg.t.upIps'), num(T.upstream), t('lg.t.ips'), T.upstream && T.ours ? 'warn' : ''],
        [t('lg.t.failed'), num(T.failed), t('lg.t.ips'), T.failed ? 'bad' : ''],
      ]));
      o.push(hints(res));
      if (res.counts_all) o.push(`<div class="card"><p class="hint">${t('lg.countsAll')}</p></div>`);
      o.push(`<div class="card"><h2>${timelineTitle(res)}</h2>${timeline(res)}</div>`);
      const users = whoFirst() && res.top_users;
      const about = (e) => `<td class="num">${num(e.n)}</td><td class="num">${num(e.hours)}</td>${whenCells(e)}<td>${badge(e)}</td><td class="num">${e.failed ? '<span class="tag bad">✕</span>' : ''}</td>`;
      o.push(`<div class="split lg-domsplit">
        <div class="card"><h2>${users ? t('lg.usersOf') : t('lg.ipsOf')} <span class="meta">${num(users ? res.users_total : res.ips_total)}</span></h2>
          <div class="scroll"><table class="t"><thead><tr><th>${users ? t('col.user') : t('col.ip')}</th><th class="num">${t('col.n')}</th>
          <th class="num">${t('col.hours')}</th><th>${t('col.first')}</th><th>${t('col.last')}</th><th>${t('col.how')}</th><th class="num">${t('col.failed')}</th></tr></thead>
          <tbody>${users ? userRows('dom', users, { unsure: res.unsure, cells: about, size: (r) => r.n, tint: failRow })
            + (res.rest.rows ? `<tr class="who-rest"><td>${esc(whoWord('others', { n: res.rest.rows }))}</td><td class="num">${num(res.rest.n)}</td><td colspan="5"></td></tr>` : '')
            : res.ips.map((e) => `<tr class="${failRow(e)}">
            <td>${ipOf(e.ip, e.first, Math.min(e.last + 59, Math.max(e.last, Math.floor(whoNow()))),
              `<button class="link mono" dir="ltr" data-lg-ip="${esc(e.ip)}">${esc(e.ip)}</button>`)}</td>${about(e)}</tr>`).join('')}</tbody></table></div></div>
        <div class="card"><h2>${t('lg.subnames')}</h2><div class="scroll"><table class="t"><tbody>
          ${res.names.map((e) => `<tr><td class="name mono" dir="ltr">${esc(e.name)}</td><td class="num">${num(e.n)}</td><td class="num meta"${e.least ? ` title="${esc(t('lg.least'))}"` : ''}>${e.least ? '≥ ' : ''}${num(e.ips)} ${t('lg.ips')}</td></tr>`).join('')}
          </tbody></table></div></div></div>`);
    } else if (res.view === 'slice') {
      const T = res.totals;
      o.push(tiles([
        [t('lg.t.ips'), num(T.ips), ''], [t('lg.t.dns'), compact(T.dns), ''],
        [t('lg.t.conn'), compact(T.conn), ''], [t('lg.t.names'), num(T.names), ''],
        [t('lg.t.failed'), num(T.failed), '', T.failed ? 'bad' : ''],
      ]));
      const counts = (e) => `<td class="num">${num(e.dns)}</td><td class="num">${num(e.conn)}</td><td class="num">${e.failed ? `<span class="tag bad">${num(e.failed)}</span>` : ''}</td>`;
      const top = (rows, key, link) => rows.map((e) => `<tr class="${failRow(e)}">
        <td>${link ? ipOf(e.ip, res.t0, upTo(res), `<button class="link mono" dir="ltr" data-lg-${key}="${esc(e[key])}">${esc(e[key])}</button>`) : mono(e[key])}</td>${counts(e)}</tr>`).join('');
      const users = whoFirst() && res.top_users;
      const head = (k) => `<thead><tr><th>${t(k)}</th><th class="num">${t('col.answers')}</th><th class="num">${t('col.conns')}</th><th class="num">${t('col.failed')}</th></tr></thead>`;
      o.push(`<div class="split"><div class="card"><h2>${users ? t('lg.topUsers') : t('lg.topIps')}</h2><div class="scroll short"><table class="t">${head(users ? 'col.user' : 'col.ip')}<tbody>${users
        ? userRows('slice', users, { ...res, cells: counts, size: (r) => r.dns + r.conn, tint: failRow }) : top(res.top_ips, 'ip', true)}</tbody></table></div></div>
        <div class="card"><h2>${t('lg.topNames')}</h2><div class="scroll short"><table class="t">${head('col.name')}<tbody>${top(res.top_names, 'name', false)}</tbody></table></div></div></div>`);
      o.push(hints(res), rowsCard(res, true));
    } else {
      o.push(hints(res), rowsCard(res, true));
    }
    return o.join('');
  }

  /** The queries of this one, beside the rest: asked for when it is drawn.
      It knows the last hours; of an older range it says nothing. */
  function askedCard(who, res) {
    if (res.t1 < whoNow() - 3600) return '';
    const back = (whoNow() - res.t0) / 3600, hours = back <= 6.1 ? 6 : back <= 24.1 ? 24 : 168;
    return `<div class="card"><h2>${esc(askWord('title'))} <span class="tag both-of hidden" data-bo-slot="${esc(askedSlot(JSON.stringify({ ...who, hours })))}"></span></h2>${askedBox(who, hours)}</div>`;
  }
  const failRow = (e) => (e.failed ? 'lg-failrow' : '');
  /** The last second that a result is about: not after now. */
  const upTo = (res) => Math.min(res.t1 - 1, Math.floor(whoNow()));
  /** When the log's day began, which the lists of today are of: in UTC. */
  const dayBegan = () => Math.floor(whoNow() / 86400) * 86400;

  /** The range the timeline covers: the one asked for, in hours or, past
      three days, in the server's days. */
  function timelineSpan(res) {
    const pts = res.timeline;
    const t0 = res.t0 != null ? res.t0 : (pts.length ? pts[0][0] : 0);
    const t1 = res.t1 != null ? res.t1 : (pts.length ? pts[pts.length - 1][0] + 3600 : t0 + 3600);
    const byDay = t1 - t0 > 72 * 3600;
    const step = byDay ? 86400 : 3600;
    /* Hours as the log counts them; days from the server's midnight. */
    const align = (ts) => (byDay ? Math.floor((ts + SERVER_TZ) / 86400) * 86400 - SERVER_TZ : Math.floor(ts / 3600) * 3600);
    const first = align(t0);
    return { byDay, step, align, first, n: Math.max(1, Math.round((align(Math.max(t0, t1 - 1)) - first) / step) + 1) };
  }
  function pickedHtml(res) {
    return `<h2 class="lg-sub">${t('lg.rowsOf', { v: mono(nameOf(PICKED.name)) })}</h2>` + hints(res) + rowsCard(res, true);
  }
  function timelineTitle(res) {
    return timelineSpan(res).byDay ? t('lg.timelineDay') : t('lg.timeline');
  }
  /** A bar per hour (or day) of the range, at its time: an hour without
      anybody is a gap, and a short range is a few bars, not a block. The
      times are the server's. */
  function timeline(res) {
    const pts = res.timeline;
    if (!pts.length) return stateHtml('empty', t('lg.nothing'));
    const { byDay, step, align, first, n } = timelineSpan(res);
    const at = new Map();
    for (const [ts, c] of pts) {
      const k = align(ts);
      at.set(k, byDay ? Math.max(at.get(k) || 0, c) : (at.get(k) || 0) + c);
    }
    const w = 900, h = 120, left = 40, bottom = 18, right = 4;
    const max = Math.max(...at.values(), 1);
    const slot = (w - left - right) / n;
    const bw = Math.max(1, Math.min(28, slot - Math.min(4, slot * 0.25)));
    const x = (ts) => left + ((ts - first) / step) * slot;
    const when = (ts) => (byDay ? dayWords(serverDay(ts))
      : `${dayMonth(ts)}${LANG === 'fa' ? '،' : ','} ${digits(clock(ts))} – ${digits(clock(ts + step))}`);
    /* A hover text has the direction of its chart, which is left to right. */
    const own = (s) => (LANG === 'fa' ? `\u2067${s}\u2069` : s);
    const bars = [...at.entries()].filter(([ts]) => ts >= first && ts < first + n * step).map(([ts, c]) => {
      const bh = Math.max(1.5, (c / max) * (h - bottom - 8));
      return `<rect class="lg-tl" x="${(x(ts) + (slot - bw) / 2).toFixed(1)}" y="${(h - bottom - bh).toFixed(1)}" width="${bw.toFixed(1)}" height="${bh.toFixed(1)}" rx="1.5">
        <title>${esc(own(`${when(ts)} · ${num(c)} ${t('lg.ips')}`))}</title></rect>`;
    }).join('');
    /* Labels at round times of the server's clock, as many as there is room
       for, each one once. */
    const every = (byDay ? [1, 2, 7, 14, 30] : [1, 2, 3, 6, 12, 24]).find((k) => k * slot >= 64) || (byDay ? 30 : 24);
    const labels = [];
    for (let i = 0; i <= n; i++) {
      const ts = first + i * step;
      const hour = Math.floor((ts + SERVER_TZ) / 3600);
      const due = byDay ? i % every === 0 : hour % every === 0;
      if (!due || x(ts) > w - 30) continue;
      const text = byDay || (hour % 24 === 0 && n > 24) ? dayMonth(ts) : digits(clock(ts));
      labels.push(`<line x1="${x(ts).toFixed(1)}" x2="${x(ts).toFixed(1)}" y1="${h - bottom}" y2="${h - bottom + 3}" class="lg-base"/>
        <text x="${x(ts).toFixed(1)}" y="${h - 4}" class="lg-axis" text-anchor="${i ? 'middle' : 'start'}">${esc(text)}</text>`);
    }
    return `<svg class="lg-tlsvg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" dir="ltr" role="img" aria-label="${esc(timelineTitle(res))}">
      <text x="${left - 6}" y="12" class="lg-axis" text-anchor="end">${esc(num(max))}</text>
      <line x1="${left}" x2="${w - right}" y1="${h - bottom}" y2="${h - bottom}" class="lg-base"/>${bars}${labels.join('')}</svg>`;
  }

  function what(r) {
    if (r.kind === 'dns') {
      const bad = r.rcode === 'SERVFAIL' || r.rcode === 'REFUSED';
      return `${esc(t('k.dns', { t: r.type }))} · ${bad ? `<span class="tag bad">${esc(r.rcode)}</span>` : esc(r.rcode)} · ` +
        `<span class="tag ${r.proxied ? 'lg-ours' : 'lg-up'}">${t(r.proxied ? 'lg.b.ours' : 'lg.b.upstream')}</span>`;
    }
    if (r.result === 'unused') return `${t('k.conn')} · <span class="meta" title="${esc(t('lg.res.unusedWhy'))}">${esc(resultWord(r.result))}</span>`;
    return `${t('k.conn')} · ` + (r.result === 'ok'
      ? esc(t('k.bytes', { d: bytes(r.down), u: bytes(r.up), s: r.seconds }))
      : `<span class="tag bad" title="${esc(r.result)}">${esc(t('k.failed', { r: resultWord(r.result) }))}</span>`);
  }

  /** Why a connection failed, in words; the log's own word on hover. */
  const resultWord = (r) => (r === 'unused' ? t('lg.res.unused') : r === 'no-sni' ? t('lg.res.noSni') : r === 'no-origin' ? t('lg.res.noOrigin') : r);
  /* `own`: rows of one user, whose name is above them: which address it was. */
  const rowsHead = (more, own, rows) => `<thead><tr><th>${t('col.when')}</th>${srvHead(rows)}<th>${t(whoFirst() && !own ? 'col.user' : 'col.ip')}</th><th>${t('col.name')}</th>
    <th>${t('col.what')}</th><th class="num">${t('col.n')}</th>${more ? '<th></th>' : ''}</tr></thead>`;
  /** Rows found are evidence: their time is in full. The newest ones, which
      lead on to profiles (`link(kind, value)`), have it as every list has.
      A DNS answer's has no seconds; the stylesheet keeps their place. */
  const rowWhen = (r, link) => `<span${r.kind === 'dns' ? ' class="lg-min"' : ''}${link
    ? timeAttrs(r.when, r.kind === 'dns' && t('lg.byMinute')) + `>${esc(shortTime(r.when))}` : `>${esc(r.when)}`}</span>`;
  const rowCells = (r, link, own) => `<td dir="ltr" class="mono">${rowWhen(r, link)}</td>${r.server ? `<td class="srv-td">${srvTag(r)}</td>` : ''}
    <td>${ipOf(r.ip, r.t, r.kind === 'dns' ? r.t + 59 : r.t, `<span dir="ltr" class="mono">${link ? link('ip', r.ip) : esc(r.ip)}</span>`, own)}</td>
    <td dir="ltr" class="name mono">${inGroup(isNoName(r.name) ? `<span class="meta" title="${esc(r.name || '')}">${t('lg.noName')}</span>` : link ? link('domain', r.name) : esc(r.name), r.group)}</td><td>${what(r)}</td>
    <td class="num">${r.kind === 'dns' ? num(r.count) : ''}</td>`;
  function rowsCard(res, paged) {
    if (!res.rows || !res.rows.length) return `<div class="card">${stateHtml('empty', t('lg.nothing'))}</div>`;
    const a = (res.offset || 0) + 1, b = (res.offset || 0) + res.rows.length;
    const total = res.total != null ? res.total : res.rows_total;
    return `<div class="card"><div class="toolbar"><h2>${t('lg.rows', { a, b, n: total })}</h2>
      <div class="end btn-line">
      ${paged ? `<button class="ghost" data-lg-page="prev" ${res.prev ? '' : 'disabled'}>${t('lg.prev')}</button>
      <button class="ghost" data-lg-page="next" ${res.next ? '' : 'disabled'}>${t('lg.next')}</button>` : ''}
      ${csvButton()}</div></div>
      <div class="scroll tall"><table class="t lg-rows">${rowsHead(true, res.user, res.rows)}<tbody>${res.rows.map((r, i) => `<tr class="${failedRow(r) ? 'lg-failrow' : ''}">
        ${rowCells(r, null, res.user)}
        <td><button class="icon-btn lg-copy" data-lg-copy="${i}" title="${esc(t('lg.copy'))}">⧉</button></td></tr>`).join('')}</tbody></table></div></div>`;
  }
  const failedRow = (r) => (r.kind === 'dns' ? (r.rcode === 'SERVFAIL' || r.rcode === 'REFUSED') : r.result !== 'ok' && r.result !== 'unused');

  /* ================= a complaint ================= */
  function fillComplaint(req) {
    $('lgCIp').value = req.user ? inForm(req.user) : req.ip;
    $('lgCAt').value = req.at;
    $('lgCSite').value = req.site || '';
    if (req.window) segOn('lgWin', req.window);
  }
  /** `req`: one to check again; without it, what the form says. */
  async function runComplaint(req) {
    if (!req) {
      const of = $('lgCIp').value.trim(), user = whoFirst() ? userOf(of) : '';
      req = { view: 'complaint', ...(user ? { user } : { ip: of }), at: $('lgCAt').value,
        window: +document.querySelector('[data-lg-win].active').dataset.lgWin, site: $('lgCSite').value.trim() };
    }
    const p = new URLSearchParams();
    if (req.site) p.set('site', req.site);
    if (req.window) p.set('w', req.window);
    COMPLAINT.route = 'complaint/' + encodeURIComponent(req.user ? `user:${req.user}` : req.ip) + '/' + encodeURIComponent(req.at) + (String(p) ? '?' + p : '');
    route(COMPLAINT.route);
    await search(COMPLAINT, req);
  }
  /** From and to, each "2026-12-21 14:10": a complaint always names its day,
      twice if it goes over midnight. */
  const rangeText = (a, b) => `${a} – ${a.slice(0, 10) === b.slice(0, 10) ? b.slice(11) : b}`;

  function strip(res) {
    const w = 900, h = 92, left = 56, right = 10, mid = (left + w - right) / 2;
    const win = res.window;
    const x = (dt) => left + ((dt + win) / (2 * win)) * (w - left - right);
    const ticks = [-win, -win / 2, 0, win / 2, win].map((dt) =>
      `<line x1="${x(dt)}" x2="${x(dt)}" y1="12" y2="${h - 18}" class="lg-grid"/><text x="${x(dt)}" y="${h - 4}" class="lg-axis" text-anchor="middle">${dt === 0 ? digits(0) : (dt > 0 ? '+' : '−') + digits(Math.abs(dt / 60)) + "'"}</text>`).join('');
    const dots = res.dots.map(([dt, kind, good, bad]) => {
      const cx = x(dt).toFixed(1);
      if (kind === 'dns') {
        return `<circle cx="${cx}" cy="30" r="4" class="${bad ? 'lg-d-bad' : good ? 'lg-d-ours' : 'lg-d-up'}"/>`;
      }
      return bad ? `<path d="M${cx - 4} 56l8 8m0-8l-8 8" class="lg-d-x"/>`
        : `<rect x="${cx - 3.5}" y="56.5" width="7" height="7" rx="1.5" class="lg-d-ok"/>`;
    }).join('');
    return `<svg class="lg-strip" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" dir="ltr" role="img"
      aria-label="${esc(t('lg.c.stripLabel', { n: res.dots.length, b: res.dots.filter((d) => d[3]).length }))}">
      ${ticks}
      <text x="${left - 8}" y="34" class="lg-axis" text-anchor="end">${t('lg.c.lane.dns')}</text>
      <text x="${left - 8}" y="64" class="lg-axis" text-anchor="end">${t('lg.c.lane.conn')}</text>
      <line x1="${mid}" x2="${mid}" y1="6" y2="${h - 18}" class="lg-now"/>
      <text x="${mid + 4}" y="12" class="lg-axis lg-nowt">${t('lg.c.reported')} ${esc(digits(res.at_when.slice(11, 16)))}</text>
      ${dots}</svg>
      <div class="legend"><span><i class="lg-k lg-d-ours"></i>${t('lg.c.legend.ours')}</span><span><i class="lg-k lg-d-up"></i>${t('lg.c.legend.up')}</span>
      <span><i class="lg-k sq lg-d-ok"></i>${t('lg.c.legend.ok')}</span><span><i class="lg-k lg-d-bad"></i>${t('lg.c.legend.bad')}</span></div>`;
  }

  /** The names of a finding, the first few of many. */
  const FEW_NAMES = 6;
  function foundNames(names) {
    const one = (n) => `<span class="lg-fname"><span class="mono" dir="${n.name === NO_SNI ? 'auto' : 'ltr'}">${esc(nameOf(n.name))}</span>
          <span class="meta">×${num(n.n)}</span>${STANDALONE || n.name === NO_SNI ? '' : `
          <button class="link" data-lg-probe="${esc(n.name)}">${t('lg.probe')}</button>
          ${H && H.role === 'operator' && !n.listed ? `<button class="link" data-lg-add="${esc(n.name)}">${t('lg.addList')}</button>` : ''}`}</span>`;
    const some = names.length > FEW_NAMES + 1 ? names.slice(0, FEW_NAMES) : names, rest = names.slice(some.length);
    return `<div class="lg-fnames">${some.map(one).join('')}</div>${rest.length ? `<details class="lg-fmore"><summary>${
      t('lg.c.moreNames', { n: num(rest.length) })}</summary><div class="lg-fnames">${rest.map(one).join('')}</div></details>` : ''}`;
  }

  function complaintHtml(res) {
    const o = [notes(res)], range = mono(rangeText(res.from_when, res.to_when));
    if (res.conn_before) o.push(`<div class="card"><p class="hint">${t('lg.c.before', { n: num(res.conn_before), h: num(res.long_s / 3600) })}</p></div>`);
    const icon = { bad: '✕', warn: '!', ok: '✓' };
    /* About an address: whose it was then stands in its place, if that is one
       user's for certain; the list under it says it in any case. */
    const of = res.user || res.ip, about = res.user ? whoTitle(res.user)
      : whoFirst() ? whoCell(res.ip, res.t0, upTo(res)) : mono(res.ip);
    const was = !res.user ? whoList(res.ip, res.t0, upTo(res)) : res.ips.length ? `<div class="who-all"><span class="meta">${t('lg.userIps')}</span>${
      res.ips.map((ip) => `<span class="who-line">${whoIp(ip)}</span>`).join('')}</div>` : '';
    /* The first question of every complaint, before the details. */
    o.push(compared(res.compare, !!res.user));
    if ((res.games || []).length) {
      o.push(`<div class="card"><h2>${t('lg.c.games')}</h2><div class="games">${res.games.map((g) => gameTile(g)).join('')}</div></div>`);
    }
    o.push(`<div class="card"><h2>${t('lg.c.found')} <span class="meta">${about} · ${range}</span>
      <span class="btn-line end">${STANDALONE ? '' : `<button class="ghost" data-lg-watch="${esc(of)}">${t('lg.watch')}</button>`}
      ${res.user ? `<button class="ghost" data-lg-user="${esc(res.user)}">${t('lg.profileUser')}</button>` : `<button class="ghost" data-lg-ip="${esc(res.ip)}">${t('lg.profile')}</button>`}
      ${csvButton()}</span></h2>${was}
      ${res.findings.map((f) => `<div class="lg-finding lv-${f.level}">
        <span class="lg-ficon">${icon[f.level] || '·'}</span>
        <div><b>${esc(msg(f.text))}</b><div class="meta">${t('lg.fix')} ${esc(msg(f.fix))}</div>
        ${f.code === 'silent' ? `<div class="lg-around">${res.around.before ? t('lg.c.lastBefore', { t: `<button class="link mono" dir="ltr" data-lg-recheck="${esc(res.around.before)}">${esc(res.around.before)}</button>` }) : ''}
          ${res.around.after ? t('lg.c.firstAfter', { t: `<button class="link mono" dir="ltr" data-lg-recheck="${esc(res.around.after)}">${esc(res.around.after)}</button>` }) : ''}
          ${warnings(res.around)}
          ${!res.around.before && !res.around.after && !(res.around.warnings || []).length ? `<span class="meta">${t('lg.c.notToday')}</span>` : ''}</div>` : ''}
        ${f.names ? foundNames(f.names) : ''}
        </div></div>`).join('')}</div>`);
    if (res.dots.length) {
      o.push(tiles([
        [t('lg.t.dns'), num(res.totals.dns), t('lg.t.ours', { n: num(res.totals.ours) })],
        [t('lg.t.conn'), num(res.totals.conn), res.totals.unused ? t('lg.unusedN', { n: num(res.totals.unused) }) : ''],
        [t('lg.t.failed'), num(res.totals.failed), '', res.totals.failed ? 'bad' : ''],
      ]));
      o.push(`<div class="card"><h2>${t('lg.c.strip', { r: range })}</h2><div class="scroll-x lg-stripwrap">${strip(res)}</div></div>`);
      o.push(rowsCard({ rows: res.rows, rows_total: res.rows_total, offset: 0, user: res.user }, false));
    }
    return o.join('');
  }

  /* ================= settings: the operator ================= */
  /* After a change is sent the state is not known until it is read again:
     what was known stays on the screen, and nothing can be sent. */
  let SET_SURE = false;       // SET is what the server has
  let SET_WAIT = '';          // or why it is not: a change was sent (a text's key)
  let SET_ERROR = null;       // or could not be read
  let SET_ASKED = 0;
  async function loadSettings() {
    if (SET_WAIT) { drawSettings(); return; }     // afterRestart() reads them
    const first = !SET_SURE, n = ++SET_ASKED;
    if (first) $('lgSettingsView').innerHTML = `<div class="card">${stateHtml('loading', '', 14)}</div>`;
    let got = null, why = null;
    try { got = await api('/api/activity/settings'); } catch (e) { why = e; }
    if (n !== SET_ASKED || SET_WAIT) return;
    SET_SURE = !why;
    SET_ERROR = why;
    if (why) { drawSettings(); return; }
    SET = got;
    drawSettings(first);
    preview();
  }

  /** The form anew. What was typed in it stays, also the question about
      switching off: not after a change, whose values are the new ones. */
  function drawSettings(first) {
    if (SET_ERROR) { $('lgSettingsView').innerHTML = stateHtml('error', errorText(SET_ERROR)); return; }
    if (!SET) return;
    if (first) { settingsHtml(); return; }
    const asked = !!document.getElementById('lgOffName');
    keepTyped($('lgSettingsView'), () => {
      settingsHtml();
      if (PREVIEW) drawPreview();
      if (asked && SET.enabled && SET_SURE) askSwitchOff(true);
    });
    if (!SET_SURE) $('lgSettingsView').querySelectorAll('[data-writes]').forEach((el) => { el.disabled = true; });
  }

  function settingsHtml() {
    const s = SET, p = s.policy;
    const found = s.found.error ? `<span class="tag bad">${esc(s.found.error)}</span>` :
      mono((s.found.interfaces || []).join(', '));
    const wait = { 'lg.s.restarting': () => t('lg.s.restarting'), 'lg.s.unsure': () => t('lg.s.unsure') }[SET_WAIT];
    $('lgSettingsView').innerHTML = `${wait ? `<div class="alert ${SET_WAIT === 'lg.s.unsure' ? 'warn' : 'ok'}" role="status">${wait()}</div>` : ''}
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
          <span><label for="lgHot">${t('lg.s.hot')}</label> ${helpButton('lgHotWhy')}</span>
          <div><input id="lgHot" type="number" min="1" max="3660" value="${p.hot_days}" data-writes class="lg-n">
            <p class="hint">${t('lg.s.hotShort')}</p>
            ${helpText('lgHotWhy', t('lg.s.hotHint'))}</div>
          <label for="lgKeep">${t('lg.s.keep')}</label>
          <div><input id="lgKeep" type="number" min="1" max="3660" value="${p.keep_days}" data-writes class="lg-n"></div>
          <label for="lgGb">${t('lg.s.limit')}</label>
          <div><input id="lgGb" type="number" min="0" step="1" value="${p.max_gb}" data-writes class="lg-n"> ${t('lg.s.gb')}
            <span class="meta">${t('lg.s.and')}</span>
            <input id="lgShare" type="number" min="0" max="90" step="1" value="${p.max_share}" data-writes class="lg-n" aria-label="${esc(t('lg.s.limit'))}, ${esc(t('lg.s.share'))}"> ${t('lg.s.share')}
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
      <div class="card"><h2>${t('lg.s.days')} <span class="meta">${num(s.days.length)}</span> ${helpButton('lgDaysWhy')}</h2>
        ${helpText('lgDaysWhy', t('lg.s.daysHint'))}
        <div class="scroll short"><table class="t"><thead><tr><th>${t('col.day')}</th><th>${t('col.kind')}</th><th class="num">${t('col.size')}</th><th></th></tr></thead>
        <tbody>${s.days.map((d) => `<tr><td dir="ltr" class="mono">${esc(d.day)}</td>
          <td><span class="tag ${d.kind === 'hot' ? 'lg-ours' : ''}">${t(d.kind === 'hot' ? 'lg.fast' : 'lg.archived')}</span></td>
          <td class="num">${esc(bytes(d.bytes))}</td>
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
      if (!SET_SURE) return;
      try {
        const got = await api('/api/activity/settings/preview', { method: 'POST', body: policyForm() });
        if (!SET_SURE) return;
        PREVIEW = got;
        drawPreview();
      } catch (e) {
        if (SET_SURE) $('lgPreview').innerHTML = stateHtml('error', e.message);
      }
    }, 200);
  }

  function drawPreview() {
    const p = PREVIEW, s = SET;
    $('lgLimitIs').innerHTML = t('lg.s.limitIs', { l: `<b>${p.limit ? bytes(p.limit) : t('lg.noLimit')}</b>`, d: bytes(s.disk.total) });
    const lines = [];
    if (p.rate.hot) {
      lines.push(t('lg.s.keepAbout', { n: `<b>${num(p.steady_days)}</b>`, s: `<b>${bytes(p.steady_bytes)}</b>`, r: bytes(p.rate.hot) }));
    } else lines.push(t('lg.s.noRate'));
    if (!p.fast_fits) lines.push(`<span class="bad-text">${t('lg.s.fastBig', { s: bytes(p.fast_bytes) })}</span>`);
    if (p.stops_in) lines.push(`<span class="warn-text">${t('lg.s.stops', { n: p.stops_in })}</span>`);
    if (p.archive_now.length) lines.push(t('lg.s.archNow', { n: p.archive_now.length }));
    lines.push(p.delete_now.length
      ? `<span class="bad-text">${t('lg.s.delNow', { n: p.delete_now.length, s: bytes(p.delete_bytes),
        d: mono(p.delete_now.length > 3 ? `${p.delete_now[0]} … ${p.delete_now[p.delete_now.length - 1]}` : p.delete_now.join(', ')) })}</span>`
      : t('lg.s.delNone'));
    const name = B.dataset.serverName || '';
    $('lgPreview').innerHTML = `<b>${t('lg.s.preview')}</b> ${lines.join(' ')}` +
      (p.needs_confirm ? `<div class="confirm-row"><label for="lgConfirm">${t('lg.s.typeName', { s: `<code>${esc(name)}</code>` })}</label>
        <input id="lgConfirm" size="20" dir="ltr" autocomplete="off" data-writes></div>` : '');
  }

  /* ================= changing it ================= */
  /** After a change the dashboard restarts to use it: wait until it answers
      again, then read everything anew. `why`: also when no answer to the
      change came, and nobody knows whether it was made. */
  async function afterRestart(why = 'lg.s.restarting') {
    SET_SURE = false;
    SET_WAIT = why;
    PREVIEW = null;
    drawSettings();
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
    SET_WAIT = '';
    if (MODE === 'settings') await loadSettings();
  }

  function askSwitchOff(again) {
    const name = B.dataset.serverName || '';
    $('lgSwitchOut').innerHTML = `<div class="confirm-row lg-confirm">
      <label for="lgOffName">${t('lg.s.typeName', { s: `<code>${esc(name)}</code>` })}</label>
      <input id="lgOffName" size="20" dir="ltr" autocomplete="off" data-writes>
      <button class="danger" id="lgOffGo" data-writes>${t('lg.s.switchOffNow')}</button></div>
      <div id="lgSwitchErr" role="alert"></div>`;
    if (!again) $('lgOffName').focus();
  }

  let SWITCHING = false;
  async function doSwitch(on) {
    if (SWITCHING) return;      // pressed twice is one change
    SWITCHING = true;
    try { await switchTo(on); } finally { SWITCHING = false; }
  }
  async function switchTo(on) {
    if (!SET_SURE || SET.enabled === on) return;      // only what differs from what is known
    const out = $('lgSwitchOut');
    const body = { on };
    /* Switching off keeps its box on a refusal, so a typo is fixed in place. */
    const say = on ? out : document.getElementById('lgSwitchErr');
    if (!on) body.confirm = $('lgOffName').value;
    say.innerHTML = `<div class="meta">${t(on ? 'lg.s.testing' : 'lg.s.saving')}</div>`;
    try {
      await api('/api/activity/switch', { method: 'POST', body });
    } catch (e) {
      if (!e.status) { await afterRestart('lg.s.unsure'); return; }
      say.innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
      if (!on) wrongWord($('lgOffName'), B.dataset.serverName || '');
      return;
    }
    await afterRestart();
  }

  let SAVING = false;
  async function save() {
    if (SAVING || !SET_SURE) return;
    SAVING = true;
    const out = $('lgSaveOut');
    const body = Object.assign(policyForm(), { interfaces: $('lgIface').value });
    if ($('lgConfirm')) body.confirm = $('lgConfirm').value;
    $('lgSave').disabled = true;
    out.textContent = t('lg.s.saving');
    try {
      await api('/api/activity/settings', { method: 'POST', body });
      await afterRestart();
    } catch (e) {
      if (e.status) {
        out.innerHTML = `<span class="bad-text" role="alert">${esc(e.message)}</span>`;
        wrongWord($('lgConfirm'), B.dataset.serverName || '');
      } else await afterRestart('lg.s.unsure');
    } finally {
      SAVING = false;
      if ($('lgSave')) $('lgSave').disabled = !SET_SURE;
    }
  }

  /* ================= wiring ================= */
  /** The rows of a name picked in a profile, under the profile. */
  async function pick(name) {
    drop(PICKED);
    const me = PICKED = Object.assign(newView('lgPicked', pickedHtml), { name: name || NO_SNI });
    const req = Object.assign({}, shownReq(SEARCH), { view: SEARCH.req.user ? 'user' : 'rows', domain: name });
    /* From the first of them on, whatever page the user's rows are at. */
    ['offset', 'after', 'back'].forEach((k) => { delete req[k]; });
    /* Without a name to search for: the rows that have none, not all. */
    if (!name) req.filters = Object.assign({}, req.filters, { no_name: true });
    await search(me, req);
    if (PICKED === me && me.res) $('lgPicked').scrollIntoView({ block: 'nearest' });
  }

  /** A row as tab-separated text. Over plain HTTP a browser may refuse the
      clipboard: then the button says why. */
  async function copyRow(res, i, btn) {
    const r = res && (res.rows || [])[i];
    if (!r) return;
    const g = whoFirst() && whoKnown(`${r.ip} ${r.t} ${r.kind === 'dns' ? r.t + 59 : r.t}`);
    const users = g ? [...new Set(g.had.map((h) => h.user))].join(' | ') + (g.had.length && !g.sure ? ' ?' : '') : '';
    const text = [r.when, ...(whoFirst() ? [users] : []), r.ip, r.kind, r.name, r.type || '', r.rcode || '', r.kind === 'dns' ? (r.proxied ? 'ours' : 'upstream') : r.result,
      r.count || '', r.down || '', r.up || '', r.seconds || '', ...(r.server ? [r.server] : [])].join('\t');
    const done = await copyText(text);
    btn.textContent = done ? '✓' : '✕';
    btn.title = done ? t('lg.copied') : copyNo();
  }

  async function exportCsv(req) {
    if (!req) return;
    try {
      if (bothOn()) {
        const half = await bothFile('lg-csv', 'logs-export', req, 'logs.csv');
        if (half) alert(half);
      } else await saveFile(await api('/api/activity/export', { method: 'POST', body: req, raw: true }), 'logs.csv');
    } catch (e) {
      alert(e.message);
    }
  }

  ROOT.addEventListener('click', (e) => {
    const el = e.target.closest('button, a');
    if (!el || !ROOT.contains(el)) return;
    const d = el.dataset;
    if (d.lgModeBtn) {
      setMode(d.lgModeBtn, true);
      if (MODE === 'search') nowIfIdle();
      return;
    }
    if (el.id === 'lgSwitch') {
      if (!SET_SURE) return;
      if (SET.enabled) askSwitchOff(); else doSwitch(true);
      return;
    }
    if (el.id === 'lgOffGo') { doSwitch(false); return; }
    if (el.id === 'lgSave') { save(); return; }
    if (d.lgMode) { setMode(d.lgMode, true); return; }
    if (d.lgRange) { setRange(d.lgRange); rerun(); return; }
    if (d.lgKind) { FILTERS.kind = d.lgKind; segOn('lgKind', d.lgKind); rerun(); return; }
    if (d.lgSide) { FILTERS.side = d.lgSide; segOn('lgSide', d.lgSide); rerun(); return; }
    if (d.lgWin) { segOn('lgWin', d.lgWin); return; }
    if (d.lgUser && viewOf(el) === COMPLAINT && COMPLAINT.picks) {      // one of several names
      fillComplaint(Object.assign({}, COMPLAINT.req, { user: d.lgUser }));
      runComplaint();
      return;
    }
    if (d.lgUser) { setMode('search'); $('lgQ').value = asked(d.lgUser); drawSays(); run(); return; }
    if (d.lgRecent) { $('lgQ').value = d.lgRecent; drawSays(); run(); return; }
    if (d.lgDomain) { e.preventDefault(); setMode('search'); $('lgQ').value = d.lgDomain; drawSays(); run(); return; }
    if (d.lgIp) { e.preventDefault(); setMode('search'); $('lgQ').value = d.lgIp; drawSays(); run(); return; }
    if (d.lgPick) { if (SEARCH.res) pick(d.lgPick === NO_SNI ? '' : d.lgPick); return; }
    if (d.lgStop) { stop(viewOf(el)); return; }
    /* Paging (the server says where the next and the previous pages begin),
       the archive, copying and the CSV: of what the button's view shows. */
    if (d.lgPage || d.lgArch || d.lgCopy !== undefined || 'lgCsv' in d) {
      const v = viewOf(el);
      if (!v.res) return;
      if (d.lgPage && v.res[d.lgPage]) search(v, Object.assign({}, shownReq(v), v.res[d.lgPage]), v.res.profile);
      if (d.lgArch) search(v, Object.assign({}, shownReq(v), { archive: true }));
      if (d.lgCopy !== undefined) copyRow(v.res, +d.lgCopy, el);
      if ('lgCsv' in d) exportCsv(shownReq(v));
      return;
    }
    if (d.lgGap) { gapSeen(); return; }
    if (d.lgComplain) {
      setMode('complaint', true);
      fillComplaint({ ip: d.lgComplain, user: whoFirst() ? userOf(d.lgComplain) : '', at: H ? H.local_now : $('lgCAt').value });
      return;
    }
    if (d.lgWatch || d.lgProbe || d.lgLookup || d.lgAdd) {
      document.dispatchEvent(new CustomEvent('sd:logs-go', { detail: { watch: d.lgWatch, probe: d.lgProbe, lookup: d.lgLookup, add: d.lgAdd } }));
      return;
    }
    if (d.lgRecheck) {
      /* The complaint shown, at another time: not what the form says by now. */
      const req = Object.assign({}, COMPLAINT.req, { at: d.lgRecheck.replace(' ', 'T').slice(0, 16) });
      fillComplaint(req);
      runComplaint(req);
      return;
    }
    if (d.lgAt) {
      const now = Date.now() / 1000;
      const base = new Date((H ? H.local_now : `${serverDay(now)}T${clock(now)}`) + ':00Z');
      $('lgCAt').value = new Date(base.getTime() - (+d.lgAt) * 60000).toISOString().slice(0, 16);
    }
  });
  function segOn(attr, v) {
    const key = 'data-' + attr.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
    ROOT.querySelectorAll(`[${key}]`).forEach((b) => {
      const on = b.getAttribute(key) === String(v);
      b.classList.toggle('active', on);
      b.setAttribute('aria-pressed', String(on));
    });
  }

  $('lgForm').addEventListener('submit', (e) => { e.preventDefault(); run(); });
  $('lgQ').addEventListener('input', drawSays);
  /* Only the text that says nothing else, or a user by the word before it. */
  suggest($('lgQ'), (user) => { $('lgQ').value = asked(user); drawSays(); run(); }, (text) => {
    const q = parse(text, H && H.local_now);
    return q.view === 'user' ? q.user : q.view === 'domain' && !text.trim().includes(' ') ? text.trim() : '';
  }, (text) => parse($('lgQ').value, H && H.local_now).user === text);
  suggest($('lgCIp'), (user) => { $('lgCIp').value = inForm(user); });
  /* The box was emptied with its own ✕: back to what is there before a search. */
  $('lgQ').addEventListener('search', () => {
    if ($('lgQ').value) return;
    drop(SEARCH);
    drop(PICKED);
    PICKED = null;
    Object.assign(SEARCH, newView('lgOut', resultHtml), { text: '' });
    route('');
    loadNow();
  });
  $('lgFailed').addEventListener('change', () => { FILTERS.failed = $('lgFailed').checked; rerun(); });
  $('lgCForm').addEventListener('submit', (e) => { e.preventDefault(); runComplaint(); });

  function applyStrings() {
    ROOT.querySelectorAll('[data-lg]').forEach((el) => { el.textContent = t(whoFirst() && el.dataset.lgUser || el.dataset.lg); });
    ROOT.querySelectorAll('[data-lg-ph]').forEach((el) => { el.placeholder = t(el.dataset.lgPh); });
    ROOT.querySelectorAll('[data-lg-label]').forEach((el) => { el.setAttribute('aria-label', t(el.dataset.lgLabel)); });
    if (NAMES) $('lgQ').placeholder = qHint();
    $('lgQ').title = t('lg.go');
    $('lgFrom').title = t('lg.from');
    $('lgTo').title = t('lg.to');
    ROOT.querySelectorAll('[data-lg-w]').forEach((el) => { el.textContent = t('lg.c.w', { n: +el.dataset.lgWin / 60 }); });
    drawHeader();
    drawSays();
    drawRecent();
    if (NOW_ON) drawNow(); else paint(SEARCH);
    paint(COMPLAINT);
    if (SET && MODE === 'settings') drawSettings();
  }

  /* In the panel: open when the place opens, redraw with the language. */
  let timer = null;
  function opened(hash) {
    if (!H) patch($('lgHead'), stateHtml('loading', '', 6));
    if (!H) loadHeader().then(() => { applyStrings(); follow(hash); });
    else { loadHeader(); follow(hash); }
    clearInterval(timer);
    timer = setInterval(() => {
      if (!shown()) { if (!STANDALONE && !ROOT.classList.contains('active')) clearInterval(timer); return; }
      refresh();
    }, 15000);
  }
  /* Read again every 15 s while it is in view, and once when it comes back:
     not for a tab in the background, nor while another panel is open. */
  const shown = () => !document.hidden && (STANDALONE || ROOT.classList.contains('active'));
  function refresh() {
    loadHeader();
    if (NOW_ON && MODE === 'search') loadNow();
  }
  document.addEventListener('visibilitychange', () => { if (shown() && H) refresh(); });
  document.addEventListener('sd:tab', (e) => {
    if (String(e.detail).split('/')[0] === 'logs') opened(location.hash.slice(1));
  });
  document.addEventListener('sd:redraw', applyStrings);
  if (STANDALONE) {
    document.addEventListener('sd:said', applyStrings);
    loadSaid();
  }
  document.addEventListener('sd:both', (e) => {
    const views = [SEARCH, COMPLAINT, ...(PICKED ? [PICKED] : [])].filter((v) => v.req);
    if (e.detail !== 'choice') {
      if (!shown()) return;
      views.filter((v) => { const s = BOTH_SLOTS.get(v.slot); return s && s.shown && s.shown !== 'both'; })
        .forEach((v) => search(v, v.req, v.res && v.res.profile));
      if (NOW_ON) loadNow();
      return;
    }
    /* What was found is of the other choice. */
    NOW_VIEW = null;
    drop(PICKED);
    PICKED = null;
    if (shown()) {
      rerun();
      if (COMPLAINT.req) search(COMPLAINT, COMPLAINT.req);
    } else [SEARCH, COMPLAINT].forEach((v) => { drop(v); Object.assign(v, newView(v.out, v.draw)); });
    if (H) drawHeader();
    if (NOW_ON && shown()) loadNow();
  });
  /* Users in place of addresses, or addresses again. */
  document.addEventListener('sd:first', () => {
    /* What was found is drawn in the other way; nothing is searched again. A
       user's own results go with the names. */
    if (!NAMES) {
      if (SEARCH.req && SEARCH.req.user) { drop(PICKED); PICKED = null; $('lgQ').value = ''; }
      if (COMPLAINT.req && COMPLAINT.req.user) $('lgCIp').value = '';
      [SEARCH, COMPLAINT].filter((v) => v.req && v.req.user).forEach((v) => {
        drop(v);
        Object.assign(v, newView(v.out, v.draw), { text: '' });
      });
    }
    applyStrings();
    if (!shown()) return;
    if (NOW_ON) loadNow(); else if (MODE === 'search') nowIfIdle();
  });

  if (STANDALONE) {
    bothTab('logs');
    /* The logs account's page has no app.js: its own language and theme. */
    const applyLang = () => {
      document.documentElement.lang = LANG;
      document.documentElement.dir = LANG === 'fa' ? 'rtl' : 'ltr';
      document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
      document.querySelectorAll('[data-i18n-title]').forEach((el) => { el.title = t(el.dataset.i18nTitle); });
      document.querySelectorAll('.seg-btn').forEach((b) => {
        b.classList.toggle('active', b.dataset.lang === LANG);
        b.setAttribute('aria-pressed', String(b.dataset.lang === LANG));
      });
      helpWords();
      applyStrings();
    };
    document.querySelectorAll('.seg-btn').forEach((b) => b.addEventListener('click', () => {
      LANG = b.dataset.lang === 'fa' ? 'fa' : 'en';
      prefs.set('sd_lang', LANG);
      applyLang();
    }));
    bindTheme($('themeBtn'));
    bindMotion($('motionBtn'));
    watchDay();
    applyLang();
    ROOT.classList.add('active');
    opened(location.hash.slice(1) || 'logs');
    window.addEventListener('hashchange', () => follow(location.hash.slice(1)));
  }
})();
