<div dir="rtl">

# CET332 – بروجكت 11: التحقيق الجنائي الرقمي بعد هجوم محاكى

برنامج بواجهة رسومية يشتغل على Kali، ويجمع الأدلة الحقيقية من Metasploitable 2، ويحللها، ويطلع تقرير حادثة HTML وPDF.
فيه كمان تاب **Attacks (lab)** بيحاكي الهجوم على الهدف المعزول بزر واحد، عشان يسيب آثار حقيقية يكتشفها التحقيق — ده بيغطّي متطلب «Prepared incident simulation» جوه البرنامج نفسه.
كل الهجمات مقصورة على عناوين المعمل الخاصة (private IP) فقط، للاستخدام التعليمي المصرّح عليه في المعمل.

## التجهيز (مرة واحدة)

1. انقل الفولدر لكالي، وشغل فيه: `bash setup.sh`
2. خلي كالي وMetasploitable على نفس شبكة Host-Only، من غير إنترنت على Metasploitable.
3. خد Snapshot لـ Metasploitable قبل التجربة.
4. افتح البرنامج: `bash run.sh`

## الترتيب

1. املأ Case ID واسم المحقق وIP الهدف وبيانات SSH، ثم **Test connection**.
2. **Take baseline**: صورة للسيرفر وهو سليم. لازم قبل الهجوم.
3. **Start capture**.
4. افتح تاب **Attacks (lab)** واضغط **Run all attacks** (أو اختار هجوم واحد واضغط Run attack). كل خطوة بتتسجل في الـ Activity.
   - الهجمات: Port scan، Web vulnerability scan، vsftpd backdoor، SSH brute force، حساب خبيث، SUID shell، cron، وlistener على 1337.
5. تقدر كمان تكتب أي ملاحظات بالإنجليزي في **Exercise** / وصف الحادثة.
6. اضغط **Finish steps 4 to 8**: يوقف الالتقاط ويجمع ويتحقق ويحلل ويطلع التقرير. أو نفذ 4 إلى 8 واحدة واحدة.
7. **Open report**.

لكل تجربة جديدة: رجع الـ Snapshot واستخدم Case ID جديد. الأدلة لا تُستبدل أبدًا.

## البونص (صفحة Bonus)

- **Live war room**: بعد Start capture افتحها، ونفذ التجربة، والإنذارات تظهر لحظة بلحظة من الترافيك. F11 لملء الشاشة.
- **Incident replay**: بعد التحليل، تعيد الحادثة زي الفيديو. اضغط على أي حدث يظهر سطر اللوج والـ SHA-256 بتاع ملفه.
- إنذارات المباشر مؤشرات أولية. النتيجة المعتمدة هي اللي في التقرير بعد تحليل اللوجات.

## المطلوب في الملف ومكانه

| المطلوب | مكانه |
|---|---|
| Simulated incident description | قسم 2 في التقرير (تكتبه أنت) |
| Lab topology and affected systems | قسم 3 |
| Evidence collection plan / methodology | قسم 4 |
| Logs, artifacts and collection | زر 5، وملحق A |
| Evidence handling / chain of custody | زر 6، وملحق B |
| Prepared incident simulation | تاب **Attacks (lab)** (Run all attacks) + الخطوات المسجلة |
| Log and traffic analysis | زر 7، وأقسام 5 و7 |
| Timeline | قسم 6 |
| Indicators of compromise | قسم 8 |
| Root cause and impact | قسم 9 |
| Recommendations | قسم 10 |

## ملاحظات

- الملفات في `cases/<Case ID>/`، وملف `capture.pcap` يفتح في Wireshark.
- كلمة السر لا تُحفظ على الجهاز.
- النتائج قواعد ثابتة: راجع كل نتيجة في مصدرها المكتوب جنبها قبل التسليم.
- **Run self-tests** يشغل 24 اختبار بعينات صغيرة في فولدر مؤقت، ولا تدخل في أي قضية.

</div>
