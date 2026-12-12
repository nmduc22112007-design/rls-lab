# Kế hoạch đánh giá rlscheck trên schema Supabase thật

> Đã chạy ngày 2026-12-11. Kết quả: [eval-results.md](eval-results.md).

## Mục tiêu

Trả lời bằng số liệu, không bằng cảm giác:

1. **Báo nhầm:** trong các finding từ Medium trở lên trên schema thật, bao nhiêu phần trăm là lỗi thật (precision)?
2. **Bỏ sót:** cấy lỗi đã biết vào schema thật thì bắt được bao nhiêu phần trăm (recall)?
3. **Độ bền:** có crash hay treo trên schema lạ không?

Ngoài phạm vi: thêm rule mới, chạy red-team thêm vòng nữa. Lỗi tìm được trong lần đánh giá sẽ thành backlog riêng.

## Nguồn schema

- 10–15 repo mã nguồn mở có thư mục `supabase/migrations`, license MIT hoặc Apache. Chọn đa dạng: app một người dùng (todo, notes), multi-tenant (team, org), SaaS starter, app có RPC hoặc trigger nhiều.
- Thêm project Supabase của chính bạn nếu có.
- **Chỉ đọc code public, áp lên PGlite cục bộ. Không chạm vào bất kỳ project Supabase đang chạy nào của người khác.**

## Hai điểm chặn cần xử lý trước (bước 0)

1. **Matrix là bắt buộc.** CLI cần file `matrix.toml`. Bảng nào không có trong matrix sẽ ra một dòng MEDIUM "not in the access matrix". Vì vậy chia làm hai chế độ:
   - **Không có matrix**, dùng cho mọi repo. Chỉ chấm các rule không phụ thuộc matrix: RLS tắt, SECURITY DEFINER, secret, user_metadata, search_path, injection. Dòng "not in the access matrix" bị loại khỏi phép tính.
   - **Có matrix viết tay**, cho 3–5 repo. Matrix suy ra từ README và code client, viết trước khi xem output của checker để tránh thiên lệch.
2. **Shim chỉ có 34 dòng.** Migration thật sẽ cần thêm schema `storage`, thêm cột cho `auth.users`, và extension (`pgcrypto`, `uuid-ossp`...). Mở rộng shim theo nhu cầu. Repo nào vẫn không áp được thì ghi lại lý do, không sửa migration của họ.

## Các bước

| # | Việc | Đầu ra |
|---|---|---|
| 0 | Mở rộng `test/supabase-shim.sql`; thêm chế độ không matrix (ví dụ cờ `--no-matrix` để bỏ dòng "not in the access matrix") | Shim mới và cờ mới, có test |
| 1 | Script `eval/run.sh`: clone repo vào thư mục tạm ngoài repo, nối migration theo thứ tự tên file, chạy `node scripts/export.mjs`, rồi chạy `rlscheck` | Mỗi repo có một CSV và một report, cùng log áp migration |
| 2 | Chấm tay mọi finding từ Medium trở lên, gán TP / FP / không chắc, kèm một dòng lý do. Một agent chấm độc lập lần hai; chỗ nào lệch thì đọc lại code | Bảng `eval/labels.csv` (repo, finding, nhãn, lý do) |
| 3 | Đối chứng với Supabase Security Advisor (bộ lint "splinter", mã nguồn mở): chạy SQL của nó trên cùng DB PGlite và so cái nào bắt được, cái nào không | Bảng so sánh rlscheck với splinter |
| 4 | Cấy lỗi để đo recall: với 5 repo, cấy từng lớp lỗi của lab (6 lỗi gốc, cộng definer RPC, user_metadata, injection). Mỗi lần cấy một lỗi rồi chạy checker | Tỷ lệ bắt được theo lớp lỗi |
| 5 | Tổng hợp số liệu, liệt kê nguyên nhân FP và FN theo rule | Mục "Real-world evaluation" trong README và writeup |

## Tiêu chí "dùng thực tế được"

- Không crash và không treo quá 10 giây trên mọi repo áp được.
- Precision của finding từ Medium trở lên **≥ 80%**. Riêng HIGH và CRITICAL thì **≥ 90%**.
- Recall trên lỗi cấy **≥ 90%**.
- Không đạt thì không công bố là "production-ready". Ghi số liệu thật, sửa các rule gây FP hoặc FN nhiều nhất, rồi đo lại.

## Rủi ro và quy tắc

- **Tìm ra lỗ hổng thật trong repo của người khác:** báo riêng cho maintainer (security advisory hoặc email trong SECURITY.md). Không đưa tên repo hay chi tiết vào repo public cho đến khi họ đã sửa. Writeup chỉ đăng số liệu tổng hợp.
- **Không commit schema hay CSV của repo khác** vào rls-lab vì vấn đề license và secret lẫn trong seed. Chỉ commit script, nhãn đã ẩn danh và số liệu.
- **Thiên lệch người chấm:** chính tác giả tool tự chấm thì dễ dễ dãi. Vì vậy cần agent chấm độc lập ở bước 2 và báo cả tỷ lệ "không chắc".
- **Mẫu nhỏ:** 10–15 repo chỉ cho tín hiệu thô. Ghi rõ cỡ mẫu khi báo số liệu.

## Ước lượng

- Bước 0–1: một buổi. Phần lâu nhất là làm migration thật áp được lên PGlite.
- Bước 2: phụ thuộc số finding, khoảng 1–2 buổi.
- Bước 3–5: một buổi.

Nên làm từng bước theo thứ tự. Sau bước 1 sẽ biết bao nhiêu repo áp được, rồi mới quyết định quy mô của bước 2.
