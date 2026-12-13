# rls-lab

English: [README.md](README.md).

Schema Supabase **cố ý có lỗ hổng** để luyện audit Row Level Security (RLS), kèm test chứng minh từng lỗi khai thác được.

> ⚠️ Chỉ dùng dữ liệu giả. Không deploy cạnh người dùng hay dữ liệu thật. Chỉ dùng để học và làm portfolio.

**Chỉ dùng trên project của chính bạn**, hoặc khi chủ project đã đồng ý bằng văn bản. `rlscheck` đọc file export do chủ project tự chạy và không bao giờ kết nối tới database. Script exploit trong `test/rest/` gửi request thật: chỉ chạy nó trên một project thử nghiệm của bạn, không bao giờ trên app của người khác hay môi trường production.

## Chạy test (offline, không cần Docker hay tài khoản)

```powershell
npm install
npm test
```

`npm test` chạy cả test Node (exploit, fix, fixture) lẫn test Python của CLI, nên cần Python 3.11 trở lên (dùng `tomllib`).

Test chạy trên [PGlite](https://github.com/electric-sql/pglite), tức Postgres chạy trong Node. File `test/supabase-shim.sql` giả lập phần Supabase mà lab cần:

- các role `anon`, `authenticated`;
- các hàm `auth.uid()`, `auth.role()`, `auth.jwt()`;
- default grant cho schema `public`.

Mỗi lời gọi đặt JWT claims vào `request.jwt.claims` rồi `set local role`, giống cách PostgREST làm. Các test "control" xác nhận RLS thật sự được áp dụng: anon đọc `notes` ra 0 dòng.

## Người dùng giả

| User | Team | Vai trò trong lab |
|---|---|---|
| alice | Alpha (owner) | nạn nhân |
| bob | Alpha (member) | nạn nhân |
| carol | Beta (owner) | người trong cuộc ở team khác |
| mallory | không có team | kẻ tấn công |

## Sáu lỗi cố ý

| Lỗi | Bảng | Mẫu quyền dự định | Lỗi nằm ở đâu | Khai thác |
|---|---|---|---|---|
| BUG-1 | `notes` | Chỉ chủ sở hữu | Policy kiểm `auth.role() = 'authenticated'` chứ không kiểm `owner_id` | mallory đọc và sửa note của alice |
| BUG-2 | `projects` | Thành viên team | `exists(...)` không ràng buộc `team_id` của project | carol (team Beta) đọc roadmap của Alpha |
| BUG-3 | `team_members` | Thành viên team, chỉ owner được mời | Policy insert chỉ kiểm `user_id = auth.uid()` | mallory tự thêm mình vào Alpha với role `owner` |
| BUG-4 | `posts` | Ai cũng đọc được, chỉ chủ sở hữu được ghi | Policy delete chỉ kiểm "đã đăng nhập" | mallory xóa bài của alice |
| BUG-5 | `admin_settings` | Chỉ admin | Tin vào `user_metadata.role`, trường mà user tự sửa được qua `supabase.auth.updateUser()` | mallory tự gắn `role: admin` rồi đọc webhook secret |
| BUG-6 | `waitlist` | (không ai đọc được từ client) | Chưa bật RLS | Chỉ cần anon key là đọc được toàn bộ email |

Có thể xâu chuỗi: BUG-3 rồi tới BUG-2. Người ngoài tự vào một team, sau đó đọc được project của mọi team.

## Cấu trúc

```
supabase/migrations/20261210000000_lab_schema.sql   schema + policy (có comment BUG-n)
supabase/seed.sql                                     dữ liệu giả
test/supabase-shim.sql                                giả lập Supabase cho PGlite, KHÔNG chạy trên Supabase thật
test/exploits.test.mjs                                một test cho mỗi lỗi, kèm control
test/fix.test.mjs                                     fix chặn exploit, giữ quyền hợp lệ, rollback đúng
test/fixtures.test.mjs                                fixture CSV của CLI còn khớp schema/fix
test/rest/exploit-rest.mjs                            bắn cùng các exploit vào project thật qua REST (chạy tay)
scripts/export.mjs                                    chạy export-policies.sql trên PGlite, in CSV
cli/rlscheck.py                                       CLI đối chiếu export với bảng quyền
cli/tests/                                            test Python của CLI + fixture CSV
```

## Chạy trên Supabase cloud

Đã kiểm chứng trên một project thật (xem [audit/report.md](audit/report.md)).

1. Tạo một project **riêng, trống** (bản miễn phí). Bật "Grant API access to new tables automatically" nếu muốn tái hiện BUG-6: project mới tắt tùy chọn này theo mặc định.
2. Mở SQL Editor và chạy file migration. **Không** chạy `test/supabase-shim.sql`.
3. Bật tạm "Allow anonymous sign-ins", rồi chạy `test/rest/exploit-rest.mjs`. Script tạo user test, in SQL để seed, rồi bắn exploit. Cách chạy ghi ở đầu file.
4. Tắt anonymous sign-ins, và xóa project khi không dùng nữa.

## Audit

Thư mục `audit/` là bản audit mẫu của chính lab này. Bắt đầu đọc từ [audit/report.md](audit/report.md).

| File | Vai trò |
|---|---|
| `export-policies.sql` | Query chỉ đọc: policy, trạng thái RLS, grant và default privileges của anon/authenticated (cả bảng lẫn cột), định nghĩa view, mã nguồn hàm tự viết và giá trị mặc định của tham số (có thể chứa secret viết cứng), kiểu cột, CHECK constraint, trigger |
| `access-matrix.md` | Bảng quyền dự định, dùng làm chuẩn đối chiếu |
| `access-matrix.toml` | Cùng bảng quyền đó, dạng máy đọc được cho CLI |
| `fix.sql` / `rollback.sql` | Sửa 6 lỗi cộng 2 điểm gia cố / hoàn tác đúng trạng thái cũ |
| `report.md` | Kết quả, bằng chứng, khuyến nghị và giới hạn |

`test/fix.test.mjs` kiểm hai chiều: exploit bị chặn, và quyền hợp lệ vẫn còn. Nó cũng kiểm rollback trả lại đúng trạng thái cũ.

## CLI: `rlscheck`

Công cụ chỉ đọc, không kết nối database. Nó đối chiếu file export với bảng quyền và báo chỗ lệch.

1. Chủ project chạy `audit/export-policies.sql` trong Supabase SQL Editor, rồi tải kết quả về dạng CSV. File chứa định nghĩa policy, grant, view, mã nguồn hàm tự viết và giá trị mặc định của tham số, kiểu cột (kể cả nhãn enum), CHECK constraint, column grant và định nghĩa trigger, không có dữ liệu dòng nào. Export làm bằng bản query cũ vẫn đọc được; khi thiếu các dòng cột, CHECK, column grant và trigger, CLI không thấy các chỗ khóa đó và báo như trước (bảng tra cứu giới hạn bằng enum vẫn ra High, column grant không được tính).
2. Viết bảng quyền dạng TOML theo mẫu `audit/access-matrix.toml`. Mỗi bảng, mỗi lệnh ghi một trong các giá trị `owner`, `team`, `team:<role>`, `admin`, `anyone`, `authenticated`, `none`, `custom`, hoặc một danh sách như `["owner", "admin"]`.
3. Chạy:

```powershell
python cli/rlscheck.py export.csv audit/access-matrix.toml
```

Không có matrix thì chạy `python cli/rlscheck.py export.csv --no-matrix`: chỉ chạy các rule không cần matrix (RLS tắt, hàm và view `SECURITY DEFINER`, secret, `user_metadata`, `search_path`, injection, policy ghi luôn đúng, và policy đọc luôn đúng trên bảng có cột trông như secret hoặc dữ liệu cá nhân như `token`, `api_key`, `email`, `phone`). Policy không được so với ý định, nên chỉ coi là lượt rà đầu.

Kết quả là báo cáo Markdown. Exit code: `0` sạch, `1` có phát hiện từ mức `--fail-on` trở lên (mặc định `high`), `2` input sai, `3` lỗi nội bộ. Vì vậy có thể gắn CLI vào CI.

Mức độ: `critical`, `high`, `medium`, `low`, `review` (CLI không tự phán được, ví dụ quyền nằm trong một hàm helper: người phải đọc tay), `info`.

Những gì CLI kiểm:

- bảng tắt RLS (kể cả partitioned table): High nếu anon/authenticated có grant, Low nếu chưa có;
- quyền admin đọc từ `user_metadata`, kể cả khi nằm sâu trong chuỗi hàm gọi nhau hoặc nằm trong policy restrictive; trigger hay RPC ghi vào `app_metadata`;
- policy không ràng buộc đúng cột chủ sở hữu của chính dòng đó, hoặc kiểm membership mà không gắn với team của dòng, với role của chính người gọi;
- mỗi nhánh `OR` ở top-level, nhánh `OR` trong sub-select membership, nhánh `CASE ... THEN true`;
- policy không có `TO` (áp cho cả anon), kiểm "đã đăng nhập" mà anon key vẫn qua (`auth.jwt() is not null`, `auth.role() is not null`), policy cho phép lệnh mà bảng quyền ghi `none`;
- member tự sửa được dòng membership của mình (đổi role, đổi team), qua grant cả bảng hoặc column grant như `grant update (muted, role)`; nếu có trigger `BEFORE UPDATE` cấp dòng chặn hoặc trả lại thay đổi (`new.role is distinct from old.role ... raise exception`, `new.role := old.role`) thì hạ xuống `review`; bảng quyết định admin mà user ghi được, kể cả qua column grant;
- view không bật `security_invoker`, materialized view, view invoker gọi hàm `SECURITY DEFINER`, RPC `SECURITY DEFINER` không kiểm người gọi;
- grant mà RLS không lọc (TRUNCATE, TRIGGER, REFERENCES, MAINTAIN), grant trên sequence, default privileges;
- SQL injection trong plpgsql: `EXECUTE` chuỗi ghép bằng `||` hoặc `format('%s')` từ tham số, lần theo biến, nhánh if/else, hàm helper private mà RPC gọi tới và `query_to_xml()` (Critical nếu hàm hoặc helper là `SECURITY DEFINER`); `%I`, `%L`, `quote_*`, `USING`, `::regclass`, tham số kiểu số/uuid và giá trị đã kiểm với danh sách cố định được coi là an toàn;
- RPC `SECURITY DEFINER` cho người gọi tự chọn bảng (`%I`, `quote_ident`, `::regclass`, `set_config('search_path')`) mà không có allow-list cố định (High): quote chặn được injection, nhưng không chặn được việc người gọi truyền `auth.users`;
- view và RPC đọc `auth.users` hay các bảng auth khác (`identities`, `sessions`, `refresh_tokens`...) hoặc `vault.decrypted_secrets` bằng quyền owner; kiểm "đã đăng nhập chưa" không được tính là bộ lọc;
- secret viết cứng trong mã hàm, giá trị mặc định của tham số, định nghĩa view và policy (JWT service_role, key Supabase/Stripe/OpenAI/AWS/GitHub..., literal gán vào biến `*_key`/`*_secret`, key truyền vào `pgp_sym_*` hay `hmac()`, webhook URL và bearer token nằm trong chuỗi lớn hơn, shared secret so với request header), kể cả trong comment. Chỉ in tiền tố và độ dài; anon key và publishable key không bị báo;
- allow-list hay tên bảng đọc từ một bảng mà API role ghi được: qua policy, khi RLS tắt, qua view, qua column grant, hoặc qua RPC `SECURITY DEFINER` có insert vào bảng đó (High; Low nếu chỉ admin theo app_metadata ghi được); không báo khi enum hay CHECK (`col in ('a', 'b')`) giới hạn cột vào những bảng mà bảng quyền vốn cho chính những người gọi đó đọc;
- hàm `SECURITY DEFINER` không cố định `search_path`, hoặc có nhưng thiếu `pg_temp` ở cuối trong khi hàm hay helper của nó gọi tên bảng không ghi schema (trong SQL hoặc trong phần literal của chuỗi `EXECUTE`), và helper invoker mà policy gọi tới cũng vậy (Low: che bảng bằng bảng tạm cần phiên SQL trực tiếp).

Kiểm chứng: sáu vòng red-team bằng AI agent. Năm vòng đầu mỗi vòng 2 agent; vòng thứ sáu có 7 agent chia theo mảng, và một agent thứ hai chạy lại từng case của họ. Mỗi case đều đã chạy thật trên PGlite (exploit hoặc chứng minh policy an toàn). Mọi case thành một biến thể trong `cli/tests/variants/` (hiện có 167, SQL áp lên lab đã sửa, kèm matrix riêng nếu cần). `cli/tests/test_rlscheck.py` ghim mức, bảng và lệnh của mọi phát hiện từ mức medium trở lên của từng biến thể lỗi (không ghim câu chữ), và bắt từng biến thể an toàn (dòng đầu `-- SAFE`) không có gì từ mức medium trở lên; biến thể mới chưa có tập kỳ vọng thì test fail. Fixture CSV sinh lại bằng `npm run fixtures`. `test/fixtures.test.mjs` báo lỗi nếu chúng lệch với SQL. `cli/tests/real/` chứa export lấy từ một project Supabase thật (kèm `json2csv.py` để chuyển kết quả `json_agg` của SQL Editor sang CSV).

Kiểm trên dự án thật: chạy `--no-matrix` trên 15 dự án Supabase mã nguồn mở mà tool chưa từng thấy ([kết quả](docs/eval-results.md), [cách làm](eval/README.md)). Không crash, mỗi dự án dưới 0,3 giây, 6/9 finding High là lỗi thật, nhưng precision từ Medium trở lên chỉ 25%, dưới ngưỡng 80% tôi đặt ra. Trên 15 dự án khác, đo khi đã khoá tool không sửa: 10/15 finding High là lỗi thật; từ Medium trở lên đạt 83% tính chung, nhưng chỉ 62% nếu bỏ dự án chiếm nhiều finding nhất. Điểm mù là quyền đọc: `select using (true)` trên bảng chứa email hoặc token. Sau khi thêm luật cho điểm mù này và khoá tool lần nữa, đo trên 15 dự án thứ ba: 6/19 finding High là lỗi thật (32%), recall tối đa 40%. Phần lớn báo động giả là RPC definer cố ý công khai (bảng xếp hạng, đăng ký nhận tin); phần bị sót là policy Storage và chủ tài khoản tự tăng credit của mình. Mọi finding vẫn cần người đọc; splinter (Security Advisor) và `rlscheck` bắt những thứ khác nhau, nên chạy cả hai.

Giới hạn:

- CLI đọc text policy bằng heuristic, không thực thi logic bên trong hàm. Hàm helper chỉ được quét các mẫu nguy hiểm (`user_metadata`, ghi `app_metadata`, đọc bảng mà user ghi được); phần còn lại ra dòng `review`.
- Khóa cột bằng code trigger chỉ được nhận ở hai dạng `new.c is distinct from old.c ... raise exception` và `new.c := old.c`, trong trigger `BEFORE UPDATE ... FOR EACH ROW` không có `WHEN` (nếu có `UPDATE OF` thì chỉ tính các cột được liệt kê), và khi đó ra `review`. Trigger kiểm thứ khác, ví dụ kiểm người gọi, vẫn cần người đọc tay.
- Rule SQL injection và secret là so mẫu trên mã nguồn, không phân tích luồng dữ liệu. Chuỗi SQL đọc từ bảng bằng `select ... into` rồi đem `EXECUTE` thì được lần theo, và tên bảng đọc từ một bảng được xét theo việc API role có ghi được bảng đó không; giá trị đi vào `EXECUTE` qua tên hàm động hay helper lạ vẫn có thể bị lọt. Allow-list chỉ được nhận ở các dạng phổ biến (`not in (...)`, `<> all(...)`, `case ... else raise`, regex có neo, bảng tra cứu). Tên bảng trong chuỗi `EXECUTE` chỉ được kiểm `pg_temp` khi là hằng (literal, `quote_ident('x')`, danh sách cố định). Giá trị người gọi không biến thành SQL được nhưng không phải tham số kiểu số hay uuid, ví dụ cột uuid đọc vào record hay tham số kiểu enum, vẫn bị báo injection khi ghép bằng `||` hay `%s`. Key định dạng lạ chỉ bắt được khi tên biến hay khóa JSON có chữ key/secret/token, là tham số `?token=` trong URL, là tham số key của `pgp_sym_*`/`hmac()`, hoặc đứng sau `Bearer`; giá trị trông như cache key (`a:b:c`), tên UPPER_SNAKE hay id object Stripe (`cus_...`) được bỏ qua trừ khi tên biến có chữ secret/password/token. Export cũ (trước định dạng `definer;<SET options>`) bỏ qua kiểm `search_path`.
- Ngoài phạm vi: bảng, policy và view ngoài `public` (kể cả policy Storage trên `storage.objects`), Edge Functions, code client. Hàm thì được quét ở mọi schema tự tạo (`private` chẳng hạn), trừ các schema của nền tảng như `auth`, `storage`, `extensions`.
- Đã đối chiếu trên một project Supabase thật (Postgres 17.12): trước khi sửa, export trùng từng hàng với PGlite (chỉ khác cách quote CSV); sau khi sửa chỉ lệch quyền `USAGE` trên sequence của anon/authenticated, vì lần chạy thật dùng dòng revoke-all cũ còn `fix.sql` hiện tại giữ `USAGE` cho `serial`. Kết quả CLI giống hệt. Hai export này có trước các dòng cột, CHECK, column grant, trigger và giá trị mặc định của tham số mà query export hiện thêm vào. Cả 6 exploit khai thác được qua REST API thật và bị chặn sau `fix.sql` (`test/rest/exploit-rest.mjs`, xem [audit/report.md](audit/report.md)). Project cũ chạy Postgres 15 thì chưa kiểm: deparse ở đó có thể khác, và chỉ một export Postgres 15 thật đặt trong `cli/tests/real/` mới kiểm được điều đó.
- Không dò live. `rlscheck` không gọi API của project bằng anon key: kiểu dò đó gửi request vào app đang chạy của người khác, nên cố ý bỏ ra.


## Tổng kết

Những gì đã làm, đo được và rút ra, gói trong một trang: [docs/summary.md](docs/summary.md).

## License

MIT, xem [LICENSE](LICENSE).
