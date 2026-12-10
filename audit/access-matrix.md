# Bảng quyền dự định (audit step 2)

Đây là "đáp án" để đối chiếu. Chủ app xác nhận bảng này **trước khi** audit. Không có bảng này thì không thể nói "A đọc được dữ liệu của B" là lỗi hay là tính năng.

Mỗi bảng chọn đúng một trong 4 mẫu, hoặc ghi rõ là ngoại lệ:

| Mẫu | Ý nghĩa |
|---|---|
| **owner** | Chỉ chủ bản ghi (`owner_id = auth.uid()`) được đọc và ghi |
| **team** | Chỉ thành viên của team sở hữu bản ghi được đọc; ai được ghi thì ghi rõ |
| **public-read / owner-write** | Ai cũng đọc được; chỉ chủ bản ghi được sửa hoặc xóa |
| **admin** | Chỉ người được backend gắn cờ admin (`app_metadata`, không phải `user_metadata`) |

## Bảng quyền của rls-lab

`—` = không được làm từ client (anon key hoặc JWT người dùng). Việc đó chỉ làm từ backend bằng service role.

| Bảng | Mẫu | SELECT | INSERT | UPDATE | DELETE |
|---|---|---|---|---|---|
| `notes` | owner | chủ bản ghi | chính mình làm chủ | chủ bản ghi, không đổi chủ | chủ bản ghi |
| `teams` | team | thành viên | — (tạo team qua backend) | — | — |
| `team_members` | team | dòng của chính mình | chỉ **owner** của team đó, chỉ thêm với role `member` | — | — |
| `projects` | team | thành viên **của đúng team đó** | — | — | — |
| `posts` | public-read / owner-write | mọi người, kể cả anon | chính mình làm tác giả | tác giả, không đổi tác giả | tác giả |
| `admin_settings` | admin | admin | admin | admin | admin |
| `waitlist` | ngoại lệ: form đăng ký | — | anon và user đã đăng nhập | — | — |

## Ngoài phạm vi audit này

- Tạo team và chuyển quyền owner (cần RPC hoặc backend; hiện client chưa làm được).
- Chống spam form `waitlist` (rate limit, captcha): đây là lớp ứng dụng, không phải RLS.
- Storage buckets, Edge Functions, secret trong bundle frontend.
