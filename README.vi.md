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
| `export-policies.sql` | Query chỉ đọc: policy, trạng thái RLS, grant của anon/authenticated |
| `access-matrix.md` | Bảng quyền dự định, dùng làm chuẩn đối chiếu |
| `access-matrix.toml` | Cùng bảng quyền đó, dạng máy đọc được cho CLI |
| `fix.sql` / `rollback.sql` | Sửa 6 lỗi cộng 2 điểm gia cố / hoàn tác đúng trạng thái cũ |
| `report.md` | Kết quả, bằng chứng, khuyến nghị và giới hạn |

`test/fix.test.mjs` kiểm hai chiều: exploit bị chặn, và quyền hợp lệ vẫn còn. Nó cũng kiểm rollback trả lại đúng trạng thái cũ.

## CLI: `rlscheck`

Công cụ chỉ đọc, không kết nối database. Nó đối chiếu file export với bảng quyền và báo chỗ lệch.

1. Chủ project chạy `audit/export-policies.sql` trong Supabase SQL Editor, rồi tải kết quả về dạng CSV. File chứa định nghĩa policy, grant, view và mã nguồn hàm tự viết, không có dữ liệu dòng nào.
2. Viết bảng quyền dạng TOML theo mẫu `audit/access-matrix.toml`. Mỗi bảng, mỗi lệnh ghi một trong các giá trị `owner`, `team`, `team:<role>`, `admin`, `anyone`, `authenticated`, `none`, `custom`, hoặc một danh sách như `["owner", "admin"]`.
3. Chạy:

```powershell
python cli/rlscheck.py export.csv audit/access-matrix.toml
```

Kết quả là báo cáo Markdown. Exit code: `0` sạch, `1` có phát hiện từ mức `--fail-on` trở lên (mặc định `high`), `2` input sai, `3` lỗi nội bộ. Vì vậy có thể gắn CLI vào CI.

Mức độ: `critical`, `high`, `medium`, `low`, `review` (CLI không tự phán được, ví dụ quyền nằm trong một hàm helper: người phải đọc tay), `info`.

Những gì CLI kiểm:

- bảng tắt RLS (kể cả partitioned table): High nếu anon/authenticated có grant, Low nếu chưa có;
- quyền admin đọc từ `user_metadata`, kể cả khi nằm sâu trong chuỗi hàm gọi nhau; trigger hay RPC ghi vào `app_metadata`;
- policy không ràng buộc đúng cột chủ sở hữu của chính dòng đó, hoặc kiểm membership mà không gắn với team của dòng, với role của chính người gọi;
- mỗi nhánh `OR` ở top-level, nhánh `OR` trong sub-select membership, nhánh `CASE ... THEN true`;
- policy không có `TO` (áp cho cả anon), policy cho phép lệnh mà bảng quyền ghi `none`;
- member tự sửa được dòng membership của mình (đổi role, đổi team); bảng quyết định admin mà user ghi được;
- view không bật `security_invoker`, materialized view, view invoker gọi hàm `SECURITY DEFINER`, RPC `SECURITY DEFINER` không kiểm người gọi;
- grant mà RLS không lọc (TRUNCATE, TRIGGER, REFERENCES, MAINTAIN), grant trên sequence, default privileges;
- SQL injection trong plpgsql: `EXECUTE` chuỗi ghép bằng `||` hoặc `format('%s')` từ tham số, lần theo biến, nhánh if/else, hàm helper private mà RPC gọi tới và `query_to_xml()` (Critical nếu hàm hoặc helper là `SECURITY DEFINER`); `%I`, `%L`, `quote_*`, `USING`, `::regclass`, tham số kiểu số/uuid và giá trị đã kiểm với danh sách cố định được coi là an toàn;
- RPC `SECURITY DEFINER` cho người gọi tự chọn bảng (`%I`, `quote_ident`, `::regclass`, `set_config('search_path')`) mà không có allow-list cố định (High): quote chặn được injection, nhưng không chặn được việc người gọi truyền `auth.users`;
- view và RPC đọc `auth.users` hay các bảng auth khác (`identities`, `sessions`, `refresh_tokens`...) hoặc `vault.decrypted_secrets` bằng quyền owner; kiểm "đã đăng nhập chưa" không được tính là bộ lọc;
- secret viết cứng trong mã hàm, định nghĩa view và policy (JWT service_role, key Supabase/Stripe/OpenAI/AWS/GitHub..., literal gán vào biến `*_key`/`*_secret`, shared secret so với request header). Chỉ in tiền tố và độ dài; anon key và publishable key không bị báo;
- allow-list hay tên bảng đọc từ một bảng mà API role ghi được: qua policy, khi RLS tắt, qua view, hoặc qua RPC `SECURITY DEFINER` có insert vào bảng đó (High; Low nếu chỉ admin theo app_metadata ghi được);
- hàm `SECURITY DEFINER` không cố định `search_path`, hoặc có nhưng thiếu `pg_temp` ở cuối trong khi hàm hay helper của nó gọi tên bảng không ghi schema (trong SQL hoặc trong phần literal của chuỗi `EXECUTE`), và helper invoker mà policy gọi tới cũng vậy (Low: che bảng bằng bảng tạm cần phiên SQL trực tiếp).

Kiểm chứng: năm vòng red-team, mỗi vòng 2 agent, mỗi case đều đã chạy thật trên PGlite (exploit hoặc chứng minh policy an toàn). Mọi case thành một biến thể trong `cli/tests/variants/` (SQL áp lên lab đã sửa, kèm matrix riêng nếu cần). `cli/tests/test_rlscheck.py` kiểm từng biến thể lỗi ra đúng phát hiện từ mức medium trở lên, không thừa không thiếu, và từng biến thể an toàn không có gì từ mức medium trở lên. Fixture CSV sinh lại bằng `npm run fixtures`. `test/fixtures.test.mjs` báo lỗi nếu chúng lệch với SQL. `cli/tests/real/` chứa export lấy từ một project Supabase thật (kèm `json2csv.py` để chuyển kết quả `json_agg` của SQL Editor sang CSV).

Giới hạn:

- CLI đọc text policy bằng heuristic, không thực thi logic bên trong hàm. Hàm helper chỉ được quét các mẫu nguy hiểm (`user_metadata`, ghi `app_metadata`, đọc bảng mà user ghi được); phần còn lại ra dòng `review`.
- Không có kiểu cột và column grant trong export, nên CLI không biết một cột đã bị khóa bằng column grant hay trigger. Trường hợp đó có thể bị báo nhầm.
- Rule SQL injection và secret là so mẫu trên mã nguồn, không phân tích luồng dữ liệu: giá trị đi vào `EXECUTE` qua một bảng, qua tên hàm động hay helper lạ có thể bị lọt; allow-list chỉ được nhận ở các dạng phổ biến (`not in (...)`, `<> all(...)`, `case ... else raise`, regex có neo, bảng tra cứu); export không có kiểu cột nên không thấy bảng tra cứu bị giới hạn bằng enum hay CHECK; tên bảng ghép vào chuỗi `EXECUTE` bằng `%I` hay `||` không được kiểm `pg_temp`; key định dạng lạ chỉ bắt được khi tên biến có chữ key/secret/token. Export cũ (trước định dạng `definer;<SET options>`) bỏ qua kiểm `search_path`.
- Ngoài phạm vi: schema khác `public` (kể cả policy của Storage), Edge Functions, code client.
- Đã đối chiếu trên một project Supabase thật (Postgres 17.12): export trùng từng hàng với PGlite (chỉ khác cách quote CSV), kết quả CLI giống hệt. Cả 6 exploit khai thác được qua REST API thật và bị chặn sau `fix.sql` (`test/rest/exploit-rest.mjs`, xem [audit/report.md](audit/report.md)). Project cũ chạy Postgres 15 thì chưa kiểm: deparse ở đó có thể khác.
- Không dò live. `rlscheck` không gọi API của project bằng anon key: kiểu dò đó gửi request vào app đang chạy của người khác, nên cố ý bỏ ra.

## License

MIT, xem [LICENSE](LICENSE).
