SessionGrant for Windows (no Go, Docker or WireGuard needed)
============================================================
The program file and the data folder are called "pacp", its short name.

1. Unzip this folder anywhere, for example Desktop\pacp.
2. Double-click START_PACP.bat.
   - Windows SmartScreen may say "Windows protected your PC" because the file is not signed:
     click "More info" then "Run anyway".
   - Windows Firewall may ask about network access: pacp only listens on 127.0.0.1 (this PC),
     so you can click Cancel.
3. Your browser opens https://127.0.0.1:8443/ . It warns about the certificate once,
   because pacp made its own certificate: click "Advanced" then "Continue to 127.0.0.1".
   You are signed in as the admin (dana.admin@example.com).
4. Click "Give access" and pick a person, a device, a service and how long. The gate on the map says
   "Opening" and turns green once the gateway confirms.
   Click Revoke: it shows "Revoke pending" until the gateway confirms, then "Revoked and confirmed".
   "Activity" is the audit log. "Guide" explains every state and colour.
5. To stop: close the black window. Your data stays in the pacp-data folder.
   To start from zero, delete pacp-data.

On Windows the enforcement is SIMULATED: decisions are computed, no packets are blocked.
Real WireGuard + nftables enforcement needs Linux (or WSL2 with virtualization enabled).

----------------------------------------------------------------------
بالمصري
----------------------------------------------------------------------
1. فك الضغط في أي مكان، مثلاً Desktop\pacp.
2. دوس دبل كليك على START_PACP.bat.
   - لو ويندوز قال "Windows protected your PC": دوس "More info" وبعدين "Run anyway" (الملف مش متوقّع رقمياً، ده طبيعي).
   - لو الـ Firewall سأل: pacp شغال على جهازك بس (127.0.0.1)، ممكن تدوس Cancel.
3. المتصفح هيفتح https://127.0.0.1:8443/ وهيحذّرك من الشهادة مرة واحدة، لأن pacp عامل شهادة لنفسه:
   دوس "Advanced" وبعدين "Continue to 127.0.0.1". هتلاقي نفسك داخل كـ admin.
4. دوس "Give access" واختار الشخص والجهاز والخدمة والمدة. البوابة على الخريطة هتقول "Opening" وتبقى خضرا لما الـ gateway يأكّد.
   دوس Revoke: هيكتب "Revoke pending" لحد ما الـ gateway يأكّد، وبعدها "Revoked and confirmed".
   صفحة "Activity" فيها الـ audit log، وصفحة "Guide" بتشرح كل حالة وكل لون.
5. علشان تقفل: اقفل الشباك الأسود. البيانات بتفضل في فولدر pacp-data. لو عايز تبدأ من الأول امسح pacp-data.

على ويندوز الحماية "SIMULATED": البرنامج بيحسب القرار بس، مش بيمنع packets بجد.
الحماية الحقيقية (WireGuard + nftables) محتاجة Linux أو WSL2 والـ virtualization شغالة.
