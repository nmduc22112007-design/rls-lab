# Báo cáo audit RLS: rls-lab

* **Đối tượng:** `supabase/migrations/20261210000000_lab_schema.sql` (schema cố ý có lỗi, dữ liệu giả)
* **Ngày:** 2026-12-10
* **Người thực hiện:** nmduc
* **Phạm vi:** RLS policy và quyền (grant) của role `anon`, `authenticated` trên schema `public`. Ngoài phạm vi: Storage, Edge Functions, secret trong frontend, chống spam form. Xem [access-matrix.md](access-matrix.md).
* **Kết luận:** 6 lỗ hổng, gồm 1 Critical, 5 High. Cả 6 đã được sửa trong [fix.sql](fix.sql), kèm 2 điểm gia cố thêm. Sau khi sửa, toàn bộ test pass (xem cuối báo cáo). Hai agent red-team độc lập không tìm được cách vượt qua bản sửa.

> Báo cáo này ghi **những gì đã kiểm tra và kết quả**. Nó không khẳng định hệ thống "an toàn tuyệt đối".

## Phương pháp

1. **Export quyền hiện tại** bằng [export-policies.sql](export-policies.sql). Query này chỉ đọc, lấy ra: policy, trạng thái RLS, grant của `anon` và `authenticated`, và default privileges.
2. **Lập bảng quyền dự định** ([access-matrix.md](access-matrix.md)): mỗi bảng được gán một trong 4 mẫu là owner, team, public-read/owner-write, admin. Bảng này là chuẩn để so sánh khi kiểm tra.
3. **Đối chiếu** policy thực tế với bảng quyền. Mỗi chỗ lệch được chứng minh bằng một test khai thác ([exploits.test.mjs](../test/exploits.test.mjs)). Test chạy trên PGlite, kèm [shim](../test/supabase-shim.sql) mô phỏng cách PostgREST đặt JWT claims và chuyển role.
4. **Sửa** trong [fix.sql](fix.sql), chạy trong một transaction. Kèm [rollback.sql](rollback.sql) để hoàn tác.
5. **Kiểm lại** ([fix.test.mjs](../test/fix.test.mjs)) theo hai chiều: exploit bị chặn, và quyền hợp lệ trong bảng quyền vẫn hoạt động. Rollback phải trả policy và grant về đúng trạng thái ban đầu.
6. **Red-team** bằng 2 agent độc lập. Một agent đi theo hướng logic policy, một agent đi theo hướng cơ chế Postgres/Supabase. Mọi phát hiện phải kèm code đã chạy thật.

## Tổng hợp

| ID | Mức | Bảng | Lỗi | Trạng thái |
|---|---|---|---|---|
| BUG-5 | **Critical** | `admin_settings` | Quyền admin dựa vào `user_metadata`, trường người dùng tự sửa được | Đã sửa |
| BUG-1 | High | `notes` | Policy kiểm "đã đăng nhập" thay vì kiểm chủ sở hữu | Đã sửa |
| BUG-2 | High | `projects` | Kiểm thành viên nhưng không ràng buộc `team_id` của project | Đã sửa |
| BUG-3 | High | `team_members` | Ai cũng tự thêm mình vào team bất kỳ, kể cả với role owner | Đã sửa |
| BUG-6 | High | `waitlist` | Chưa bật RLS: anon key đọc được toàn bộ email | Đã sửa |
| BUG-4 | High | `posts` | Ai đăng nhập cũng xóa được bài của người khác | Đã sửa |
| H-1 | Low | `team_members` | Owner cấp được quyền owner cho người khác; owner được thêm theo cách này không gỡ được từ client | Đã gia cố |
| H-2 | Low | toàn schema | API role còn quyền TRUNCATE/TRIGGER/REFERENCES và quyền trên sequence | Đã gia cố |

Mức độ được xếp theo tác động và điều kiện khai thác: ai khai thác được, và khai thác được gì. Tôi chưa tính điểm CVSS.

## Chi tiết

### BUG-5 (Critical): tự nâng quyền admin qua `user_metadata`

- **Dự định:** chỉ admin do backend gắn cờ mới được truy cập `admin_settings`.
- **Thực tế:** policy kiểm `auth.jwt() -> 'user_metadata' ->> 'role' = 'admin'`. Mọi user đều tự sửa được `user_metadata` của mình bằng `supabase.auth.updateUser({ data: { role: 'admin' } })`.
- **Tác động:** bất kỳ tài khoản nào cũng đọc và ghi được cấu hình admin, kể cả webhook secret.
- **Bằng chứng:** test `BUG-5 admin_settings: self-set user_metadata.role grants admin`.
- **Sửa:** chuyển sang `app_metadata`, trường chỉ service role mới ghi được.
- **Kiểm lại:** user giả mạo `user_metadata` thấy 0 dòng; admin có `app_metadata` thấy đủ 2 dòng. Red-team thử lồng `app_metadata` vào bên trong `user_metadata` cũng thấy 0 dòng.
- **Lưu ý vận hành:** khi đổi `app_metadata` của một user, thay đổi chỉ có hiệu lực từ lần JWT được refresh tiếp theo.

### BUG-1 (High): `notes` chỉ kiểm "đã đăng nhập"

- **Dự định:** owner-only.
- **Thực tế:** `using (auth.role() = 'authenticated')`.
- **Tác động:** mọi user đọc và sửa được ghi chú riêng tư của mọi người.
- **Sửa:** `owner_id = (select auth.uid())` cho cả `using` lẫn `with check`, để không ai tạo được note đứng tên người khác hay chuyển note của mình sang người khác.
- **Kiểm lại:** mallory thấy 0 dòng và sửa được 0 dòng. Alice vẫn đọc và sửa được note của mình, nhưng không chuyển được note sang bob.

### BUG-2 (High): kiểm thành viên nhưng không ràng buộc team

- **Dự định:** chỉ thành viên của đúng team mới thấy project của team đó.
- **Thực tế:** `exists(select 1 from team_members where user_id = auth.uid())`, thiếu điều kiện `team_id`.
- **Tác động:** là thành viên của bất kỳ team nào cũng đọc được project của mọi team. Đây là lỗi rò dữ liệu chéo giữa các tenant.
- **Sửa:** thêm `m.team_id = projects.team_id`.
- **Kiểm lại:** carol (team Beta) không còn thấy Alpha nhưng vẫn thấy Beta; bob vẫn thấy Alpha.

### BUG-3 (High): tự gia nhập team bất kỳ

- **Dự định:** chỉ owner của team mới được mời thành viên.
- **Thực tế:** policy insert chỉ kiểm `user_id = auth.uid()`.
- **Tác động:** người ngoài tự thêm mình vào bất kỳ team nào với role owner. Kết hợp với BUG-2 thì đọc được project của mọi team.
- **Sửa:** người gọi phải là owner của chính team đó, và dòng mới phải có `role = 'member'` (gia cố H-1).
- **Kiểm lại:**
  - người ngoài không thêm được;
  - member thường không mời được ai;
  - owner không cấp được quyền owner;
  - owner mời member vẫn chạy bình thường.

### BUG-6 (High): `waitlist` chưa bật RLS

- **Dự định:** client chỉ được thêm email vào danh sách chờ, không ai đọc lại được danh sách.
- **Thực tế:** RLS tắt. Với grant mặc định, anon key đọc và ghi được toàn bộ bảng.
- **Tác động:** lộ danh sách email (dữ liệu cá nhân) cho bất kỳ ai cầm anon key, mà anon key thì công khai trong frontend.
- **Sửa:** bật RLS và chỉ tạo policy INSERT.
- **Kiểm lại:** anon đọc được 0 dòng, đăng ký vẫn chạy.

### BUG-4 (High): xóa bài của người khác

- **Dự định:** public-read / owner-write.
- **Thực tế:** policy delete là `using (auth.uid() is not null)`.
- **Tác động:** mọi user xóa được bài của bất kỳ ai, trên toàn bảng. Lỗi này không làm lộ dữ liệu, nhưng một tài khoản tự đăng ký là đủ để xóa sạch nội dung của mọi người. Ban đầu tôi xếp Medium, rồi nâng lên High sau red-team của CLI: để Medium thì CI với ngưỡng mặc định sẽ cho qua lỗi này.
- **Sửa:** `author_id = (select auth.uid())`.
- **Kiểm lại:** mallory xóa được 0 dòng, alice xóa được bài của mình, anon vẫn đọc được bài.

### H-2 (Low): quyền ngoài phạm vi kiểm soát của RLS

- **Phát hiện bởi:** cả 2 agent red-team, mỗi agent tìm ra độc lập.
- **Vấn đề:** grant mặc định cho `anon` và `authenticated` gồm TRUNCATE, TRIGGER, REFERENCES và toàn quyền trên sequence. RLS không chặn TRUNCATE. Một phiên SQL chạy dưới role anon có thể xóa sạch mọi bảng, đọc `last_value` của sequence để biết số lượt đăng ký, hoặc `setval` làm hỏng form đăng ký.
- **Vì sao xếp Low:** PostgREST không phát lệnh TRUNCATE hay gọi hàm trên sequence, nên hiện chưa khai thác được qua API. Đây là gia cố phòng thủ nhiều lớp.
- **Sửa:** revoke các quyền này, cả trên bảng hiện có lẫn trong default privileges cho bảng tạo sau. Cột identity vẫn tự sinh giá trị bình thường mà không cần quyền trên sequence.
- **Giữ `USAGE` trên sequence:** `fix.sql` chỉ revoke `select, update`, vì cột `serial`/`bigserial` cần `USAGE` để gọi `nextval()` khi insert. Bản đầu revoke toàn bộ; dòng này được sửa sau lần kiểm trên Supabase thật, nên lần kiểm đó chạy bản cũ (khác biệt chỉ ở quyền sequence, không ảnh hưởng 6 exploit).

## Khuyến nghị chưa áp dụng

Các điểm dưới đây đều do red-team tìm ra, đã chạy thử thật. Mức độ thấp, hoặc là quyết định thiết kế cần chủ app chọn.

| Điểm | Vì sao chưa áp dụng | Khuyến nghị |
|---|---|---|
| **Dò sự tồn tại qua lỗi ràng buộc.** Insert note với `id` của người khác gặp lỗi `duplicate key` hoặc `ON CONFLICT` trả 0 dòng, từ đó biết note có tồn tại | Id là UUID ngẫu nhiên nên khó khai thác. Chặn bằng grant theo cột sẽ làm hỏng upsert từ client | `grant insert (body)` trên `notes` (tương tự `posts`) nếu client không dùng upsert. Không bao giờ dùng id tuần tự cho bảng owner-only |
| **Owner dò được thành viên team** (lỗi PK) và **dò UUID nào là tài khoản thật** (lỗi FK sang `auth.users`) | Chỉ owner làm được. Cách sửa đúng là đổi thiết kế luồng mời | Chuyển việc mời sang RPC `SECURITY DEFINER` (`set search_path = ''`, nhận email, trả một thông báo chung cho mọi trường hợp). Hoặc ghi rõ vào bảng quyền rằng owner được biết thành viên team mình |
| **Default privileges tự cấp EXECUTE** cho mọi hàm mới | Lab chưa có hàm nào | Trước khi thêm RPC: `alter default privileges in schema public revoke execute on functions from anon, authenticated;` và `alter default privileges revoke execute on functions from public;` (không có `in schema`: default ACL theo schema chỉ cộng thêm quyền, nên revoke PUBLIC trong `in schema` không có tác dụng). Sau đó grant thủ công cho từng hàm |
| **Quyền `MAINTAIN`** (Postgres 17+: LOCK, VACUUM...) vẫn còn | Cú pháp revoke này lỗi trên Postgres bản cũ hơn | Trên project Postgres 17: `revoke maintain on all tables in schema public from anon, authenticated;` |
| **EXPLAIN lộ số dòng bị RLS lọc** | Chỉ khai thác được khi bật `db-plan-enabled` của PostgREST | Giữ tắt trên production |
| **Owner mời thành viên bằng `.insert(...).select()` báo lỗi RLS** | Đúng theo bảng quyền: owner không được SELECT dòng của người khác | Frontend gọi insert không kèm `.select()`. Nếu muốn owner thấy thành viên, cập nhật bảng quyền trước rồi mới thêm policy |

## Đối chiếu tự động bằng `rlscheck`

Bước 3 ở trên giờ chạy được bằng [cli/rlscheck.py](../cli/rlscheck.py), trên file export và [access-matrix.toml](access-matrix.toml). Trên export của schema gốc, CLI ra đúng 6 lỗi như audit thủ công. Trên export sau `fix.sql`, nó không còn gì từ mức medium trở lên. Sáu vòng red-team bằng AI agent (mỗi case đều chạy thật) đã thêm 159 biến thể vào `cli/tests/variants/` (thêm 6 từ lần kiểm trên 15 dự án thật, xem [eval-results.md](../docs/eval-results.md)), gồm cả case báo sót lẫn case báo nhầm. Test ghim đúng tập phát hiện từ mức medium trở lên của từng biến thể lỗi, và bắt từng biến thể an toàn không có gì từ mức medium trở lên. CLI chỉ đọc text policy nên không thay được bước 3 làm tay: nó giúp không bỏ sót các mẫu lỗi phổ biến.

## Đối chiếu trên Supabase thật (2026-12-10)

Project Free mới, trống (`Postgres 17.12`). Lúc tạo project tôi **bật** "Grant API access to new tables automatically" để có grant giống lab, và **tắt** "Enable RLS on new tables automatically". Chạy migration của lab trong SQL Editor, export, chạy `fix.sql`, export lần nữa. Không seed dữ liệu.

- **Export trùng từng dòng với PGlite** trước khi sửa: cùng text deparse của policy, cùng grant. Sau khi sửa chỉ lệch 4 dòng quyền `USAGE` trên sequence (`waitlist_id_seq` và default privileges, cho anon và authenticated): lần chạy thật dùng dòng revoke-all cũ, còn `fix.sql` hiện tại giữ `USAGE` để insert vào cột `serial` vẫn chạy. `rlscheck` ra đúng 1 Critical, 5 High (exit 1) trước khi sửa, và không còn gì từ medium trở lên (exit 0) sau khi sửa. Hai file export nằm trong `cli/tests/real/` và có test hồi quy riêng.
- **Default privileges có hai chủ:** `postgres` và `supabase_admin`. `alter default privileges` trong `fix.sql` chỉ sửa được phần của `postgres`, và đó cũng là phần áp cho bảng mà user tạo (SQL Editor và migration chạy dưới `postgres`). Phần của `supabase_admin` chỉ áp cho object do nền tảng tạo. Export giờ bỏ qua phần này, vì user không sửa được và nó cũng không đụng tới bảng của họ.
- **Mặc định khi tạo project mới đã khác:** "Grant API access to new tables automatically" giờ tắt sẵn. Trên những project như vậy, một bảng tắt RLS mà không có grant thì API chưa chạm tới được. `rlscheck` giờ đọc grant thật: có grant thì báo High, không có thì báo Low.
- SQL Editor tự hiện cảnh báo khi tạo bảng không có RLS ("Run and enable RLS"). Như vậy Supabase đã chặn được BUG-6 ở bước tạo bảng, trừ khi người dùng bấm bỏ qua. Năm lỗi còn lại không có cảnh báo nào.

### Exploit qua REST API thật

[test/rest/exploit-rest.mjs](../test/rest/exploit-rest.mjs) bắn 6 exploit qua PostgREST và GoTrue của chính project đó, giống cách một attacker chỉ có publishable key làm. User test là 3 anonymous user (alice, mallory, carol). Họ có role `authenticated` và `auth.uid()` thật, và không ai phải tạo mật khẩu. Tôi bật anonymous sign-ins chỉ trong lúc test rồi tắt lại. Dữ liệu là dữ liệu giả, và script chỉ in status code và số dòng, không in nội dung.

| | Sau `rollback.sql` (lỗi) | Sau `fix.sql` |
|---|---|---|
| BUG-1 mallory đọc và sửa note của alice | khai thác được: đọc 1, sửa 1 | bị chặn: đọc 0, sửa 0 |
| BUG-2 carol (team Beta) đọc roadmap của team Alpha | khai thác được: 1 dòng | bị chặn: 0 dòng |
| BUG-3 mallory tự thêm mình vào Alpha với role owner | khai thác được: 201 | bị chặn: 403 `42501` |
| BUG-4 mallory xóa bài của alice | khai thác được: 1 dòng | bị chặn: 0 dòng |
| BUG-5 mallory tự đặt `user_metadata.role = admin` (`PUT /auth/v1/user`), refresh token, đọc `admin_settings` | khai thác được: 1 dòng | bị chặn: 0 dòng |
| BUG-6 chỉ cần anon key là đọc được email trong waitlist | khai thác được: 3 dòng | bị chặn: 0 dòng |
| Đối chứng: alice đọc note của mình, anon đọc posts, anon đăng ký waitlist | chạy | chạy |

Chi tiết đáng ghi: sau khi sửa, PostgREST trả `200` với 0 dòng chứ không trả lỗi, vì RLS lọc dòng một cách im lặng. Chỉ có INSERT vi phạm `with check` mới trả `403`. Vì vậy một app bị chặn sai cũng sẽ không báo lỗi gì: nếu cần, phải kiểm bằng số dòng.

## Áp dụng và hoàn tác

1. Chạy `fix.sql` trên **bản staging** trước, chạy lại test và các luồng chính của app, rồi mới chạy trên production.
2. Nếu app hỏng: chạy `rollback.sql`. Script này trả policy và grant về đúng trạng thái cũ (có test kiểm), nhưng **mở lại cả 6 lỗ hổng**. Chỉ dùng tạm trong lúc sửa bản fix.

## Giới hạn của audit này

- Test exploit tự động (`npm test`) chạy trên PGlite với shim giả lập Supabase. Cả 6 exploit cũng đã được bắn tay qua REST API của một project Supabase thật, trước và sau khi sửa (xem mục dưới). Test bằng REST không chạy trong `npm test` vì nó cần project thật.
- Red-team là 2 agent AI. Họ đã thử hơn 30 kỹ thuật (danh sách trong log), nhưng không thay được một pentest thủ công.

## Kết quả kiểm lại

```
npm test  →  186 test Node + 117 test Python, tất cả pass
  9 test exploits (lỗ hổng tồn tại trên schema gốc)
  6 test fix (exploit bị chặn, quyền hợp lệ còn nguyên)
  1 test hardening (TRUNCATE / sequence bị từ chối, đăng ký vẫn chạy)
  1 test rollback (fix + rollback == trạng thái gốc, gồm cả grant)
  167 test fixture (CSV của CLI khớp với SQL sinh ra nó: lab trước/sau sửa và 165 biến thể)
  117 test CLI (lab trước/sau sửa, 165 biến thể red-team và kiểm thực tế, export Supabase thật, hint, input sai)
```
