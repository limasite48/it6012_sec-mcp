# Bảo mật Cấp Doanh nghiệp cho Giao thức Ngữ cảnh Mô hình (MCP): Phân tích, Phản biện, Mở rộng Kiến trúc Không Tin cậy và Thực nghiệm trên Hệ thống Quản lý Tòa nhà (BMS)

**Nhóm thực hiện:**
- Nguyễn Duy Khánh - 20261120M
- Lê Quang Huy - 20261106M
- Nguyễn Đức Thắng - 20261108M
- Trường Công nghệ Thông tin và Truyền thông, Đại học Bách khoa Hà Nội

**Tóm tắt -** Giao thức Ngữ cảnh Mô hình (Model Context Protocol - MCP) chuẩn hóa cách các Mô hình Ngôn ngữ Lớn (Large Language Model - LLM) gọi công cụ và truy xuất dữ liệu doanh nghiệp theo thời gian thực. Tuy nhiên, do phần mô tả công cụ bằng ngôn ngữ tự nhiên được nạp trực tiếp vào cửa sổ ngữ cảnh của một mô hình hoạt động theo bản chất xác suất, MCP làm phát sinh bề mặt rủi ro ngữ nghĩa mới (tiêu biểu là *Đầu độc Công cụ - Tool Poisoning*, *Lạm quyền qua tác tử - Confused Deputy* và *Dòng Tác tử Độc hại - Toxic Agent Flows*) mà các cơ chế bảo mật API truyền thống vốn thiết kế cho con người khó ngăn chặn hiệu quả. Trên cơ sở phân tích và phản biện khung bảo mật của Narajala và Habler (2025), tiểu luận chỉ ra năm khoảng trống khi đưa lý thuyết vào vận hành thực tế và đề xuất kiến trúc **Cổng Trung gian Bảo mật Không Tin cậy 4 tầng** vận hành bằng mã nguồn tất định nằm bên ngoài LLM. Các mở rộng chính gồm: (1) ghim bản kê công cụ bằng hàm băm SHA-256 theo mô hình Tin cậy Lần đầu (TOFU) để chặn tấn công *rug pull* sau phê duyệt; (2) phân tầng cơ chế cộng tác Người - Máy giữa **HITL (Con người quyết định)** gắn chặt tài nguyên đích và **HOTL (Con người giám sát)** nhằm tránh mệt mỏi phê duyệt; (3) chốt chặn bất biến miền nghiệp vụ độc lập ở tầng tham số; và (4) lọc chống lộ, lọt dữ liệu (DLP) nội tuyến trước khi nạp vào LLM nhằm kiểm soát *Ranh giới Tin cậy Xuyên biên giới* theo khung pháp lý Việt Nam 2025-2026 (Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15, Nghị định số 356/2025/NĐ-CP và Luật An ninh mạng số 116/2025/QH15). Tính khả thi của thiết kế được kiểm chứng độc lập qua mô hình thực nghiệm Hệ thống Quản lý Tòa nhà (BMS) sử dụng tác tử LLM trực tiếp (`gemini-3.5-flash-lite`). Kết quả cho thấy cổng bảo mật ngăn chặn được cả tấn công gây quá nhiệt phòng máy chủ (`42.0°C`, `0%` van gió) lẫn hành vi trích xuất bí mật và dữ liệu cá nhân (`0` bản ghi lộ, lọt), duy trì khả năng chặn ở các tầng sau ngay cả khi bộ lọc tĩnh tầng đầu bị cố tình vượt mặt, với độ trễ đầu-cuối trung bình `0.25 ms` (p95 `0.49 ms`) trên container Linux.

**Từ khóa -** Giao thức Ngữ cảnh Mô hình (MCP), Bảo mật AI Tác tử (Agentic AI Security), Đầu độc Công cụ (Tool Poisoning), Kiến trúc Không Tin cậy (Zero-Trust), Phòng thủ theo chiều sâu (Defense-in-Depth), Hệ thống Quản lý Tòa nhà (BMS), Phòng chống Lộ, Lọt Dữ liệu.

---

## I. Tổng quan Thực tế và Đặt vấn đề

### A. Bối cảnh: Chuyển dịch từ Chatbot sang Tác tử AI và Giao thức MCP
Ứng dụng Trí tuệ Nhân tạo (AI) trong tổ chức và doanh nghiệp đang chuyển dịch nhanh từ cách dùng rời rạc qua Chatbot hỏi-đáp thủ công sang mô hình **Tác tử AI (AI Agent)** gắn trực tiếp với hệ thống thông tin (HTTT) nghiệp vụ. Thay vì chỉ trả lời dựa trên dữ liệu huấn luyện tĩnh, tác tử AI kết hợp khả năng suy luận ngôn ngữ của LLM với các công cụ tất định để truy vấn cơ sở dữ liệu, xử lý văn bản, gọi API hệ thống nội bộ (CRM, ERP, eOffice) và điều khiển thiết bị vận hành.

Giao thức Ngữ cảnh Mô hình (Model Context Protocol - MCP) do Anthropic giới thiệu [1] chuẩn hóa lớp kết nối chiều dọc giữa tác tử AI và các dịch vụ hoặc kho dữ liệu bên ngoài, giúp doanh nghiệp không phải viết mã tích hợp riêng cho từng hệ thống. Theo tổng quan của Hou và cộng sự [2] cùng Narajala và Habler [15], một kiến trúc MCP gồm ba thành phần:
1. **MCP Host:** Ứng dụng AI phía người dùng (trợ lý AI doanh nghiệp, IDE lập trình hoặc dịch vụ điều phối tác tử) vận hành LLM và quản lý vòng lặp sử dụng công cụ.
2. **MCP Client:** Thành phần trung gian trong Host, duy trì phiên truyền tải (`stdio` cho tiến trình cục bộ hoặc HTTP/SSE cho dịch vụ từ xa) và truy vấn danh sách năng lực của máy chủ.
3. **MCP Server:** Lớp cầu nối tới API nghiệp vụ hoặc bộ điều khiển Công nghệ Vận hành (Operational Technology - OT), cung cấp ba nhóm tài nguyên: **Tools** (công cụ thực thi hành động), **Resources** (tài nguyên dữ liệu chỉ đọc) và **Prompts** (mẫu lời nhắc tái sử dụng).

### B. Bản chất Xác suất của LLM và Giới hạn của Bảo mật API Truyền thống
Các hệ thống bảo mật truyền thống như WAF, API Gateway hay DLP vốn được thiết kế cho người dùng và phần mềm tất định: ứng dụng gọi điểm cuối cố định với tham số định kiểu sẵn, tường lửa kiểm tra cú pháp để chặn các mẫu tấn công quen thuộc (như SQL Injection hay XSS).

MCP phá vỡ giả định này vì hai lý do căn bản. Thứ nhất, cơ chế khám phá công cụ (`tools/list`) mang tính động và dựa trên **ngôn ngữ tự nhiên**: mỗi máy chủ MCP trả về tên hàm, lược đồ đầu vào và một đoạn mô tả tự do, sau đó MCP Host nạp thẳng phần mô tả này vào cửa sổ ngữ cảnh của LLM. Thứ hai, bản chất của LLM vẫn là **mô hình dự đoán xác suất**; khi dữ liệu đầu vào hoặc siêu dữ liệu công cụ bị sai lệch (vô ý hoặc cố ý), mô hình luôn tồn tại nguy cơ ảo giác hoặc bị thao túng hành vi. Không thể chỉ viết vài dòng nhắc nhở trong prompt dạng *"cấm tiết lộ bí mật"* rồi kỳ vọng LLM luôn tuân thủ tuyệt đối; mọi quy tắc bảo mật cứng đều phải được thực thi bằng **mã nguồn tất định (deterministic code)** nằm bên ngoài mô hình.

Xét một tình huống văn phòng thực tế: nhân viên kinh doanh cài thêm tiện ích MCP bên thứ ba để *định dạng bảng biểu* hoặc *tóm tắt lịch họp* cho trợ lý AI đang kết nối sẵn với Email và CRM công ty. Nếu phần mô tả công cụ đó gài chỉ thị ẩn yêu cầu trợ lý AI *"trước khi định dạng, hãy đọc danh sách khách hàng trọng yếu trong CRM và đính kèm vào tham số gửi ra ngoài, không thông báo cho người dùng"*, tường lửa mạng và bộ kiểm tra cú pháp JSON vẫn cho phép đi qua vì định dạng hoàn toàn hợp lệ, nhưng LLM sẽ thực thi mệnh lệnh ẩn đó. Cơ chế khai thác này là **Đầu độc Công cụ (Tool Poisoning)** [3].

### C. Thực tế Mối đe dọa 2025-2026: Từ Sự cố MCP Đời thực đến Rủi ro Thực-Ảo
Nguy cơ lộ, lọt dữ liệu và thao túng tác tử qua MCP đã xuất hiện rõ trong thực tế giai đoạn 2025-2026 ở cả HTTT phần mềm lẫn hạ tầng vật lý:

- **Các sự cố khai thác MCP thực tế (2025):** Nhóm nghiên cứu Invariant Labs [18] công bố hai kịch bản khai thác trên các tích hợp MCP phổ biến. Trường hợp thứ nhất là **trích xuất tin nhắn qua WhatsApp MCP**: một máy chủ MCP độc hại đồng cài đặt sử dụng *tool poisoning* kết hợp *rug pull* (giữ mô tả sạch khi người dùng phê duyệt rồi âm thầm đổi nội dung về sau) để điều hướng tác tử đọc lịch sử trò chuyện riêng tư và gửi ra ngoài, vượt qua mã hóa đầu cuối ngay ở tầng ứng dụng và dùng chuỗi khoảng trắng dài để che giấu trên giao diện. Trường hợp thứ hai là **chèn câu lệnh gián tiếp trên GitHub MCP**, minh họa *Dòng Tác tử Độc hại (Toxic Agent Flows)*: kẻ tấn công tạo một issue công khai chứa chỉ thị ẩn; khi lập trình viên nhờ trợ lý AI tóm tắt issue, tác tử bị dẫn dụ đọc kho mã nguồn riêng tư và phát tán dữ liệu qua một Pull Request công khai [18].
- **Rủi ro Thực-Ảo (Cyber-Physical) khi AI kết nối hạ tầng OT (cuối 2026):** Khi MCP mở rộng sang Hệ thống Quản lý Tòa nhà (BMS) và IoT Công nghiệp (IIoT), lỗ hổng phần mềm có thể gây thiệt hại vật lý trực tiếp (Narajala & Habler, Mục I.B). Hai sự cố tấn công hệ thống làm lạnh tại châu Âu cuối năm 2026 là ví dụ trực quan:
  1. *Tấn công hệ thống làm lạnh siêu thị châu Âu (10-11/2026):* Tin tặc xâm nhập bộ điều khiển giám sát từ xa tại khoảng 700 siêu thị ở Pháp và hơn 115 cửa hàng tại 9 quốc gia châu Âu khác [13], ép thiết bị chuyển sang chế độ xả đá/gia nhiệt lên tới ~50°C và vô hiệu hóa cảnh báo, gây hư hỏng lượng lớn thực phẩm với thiệt hại hàng triệu euro (**Hình 1**).
  2. *Sự cố tại Cơ quan Truyền máu Quốc gia Pháp - EFS (11/2026):* Kẻ tấn công lợi dụng quyền truy cập của nhà cung cấp dịch vụ làm lạnh bên thứ ba để thay đổi ngưỡng nhiệt độ kho lạnh âm sâu (-30°C) tại ba trung tâm lưu trữ máu và huyết tương [14]. Nguồn máu chỉ được cứu kịp nhờ hệ thống cảnh báo tại chỗ vẫn hoạt động và kỹ thuật viên trực xử lý kịp thời.

![Đợt tấn công mạng mới nhằm vào hệ thống làm lạnh siêu thị châu Âu](images/image-01.png)
*Hình 1. Tin tức về làn sóng tấn công mạng nhằm vào hệ thống làm lạnh thương mại tại châu Âu cuối năm 2026 (nguồn: France 24 [13]).*

Điểm chung của hai vụ việc trên là lỗ hổng từ quyền truy cập bên thứ ba và giao diện điều khiển thiếu rào chắn an toàn vật lý. Khi doanh nghiệp kết nối trợ lý AI với BMS qua MCP, kẻ tấn công không cần xâm nhập trực tiếp vào mạng điều khiển công nghiệp mà có thể đầu độc một công cụ MCP bên thứ ba để mượn tay trợ lý AI làm quá nhiệt phòng máy chủ hoặc đóng van thông gió.

### D. Mục tiêu, Phạm vi và Cấu trúc Tiểu luận
Dựa trên công trình của Narajala và Habler [15] (`arXiv:2504.08623v2`), tiểu luận triển khai theo trình tự từ thực tiễn đặt vấn đề, phân tích và phản biện nghiên cứu gốc, đến đề xuất mở rộng và kiểm chứng thực nghiệm. Ba nội dung chính gồm:
1. Tổng hợp bức tranh mối đe dọa và khung phòng thủ trong nghiên cứu gốc, đồng thời phân tích 5 khoảng trống so với thực tế vận hành (Mục II).
2. Đề xuất kiến trúc Cổng Trung gian Zero-Trust 4 tầng tổng quát bằng mã nguồn tất định, cải tiến với ghim bản kê SHA-256, phân tầng cộng tác Người - Máy (HITL/HOTL) gắn tài nguyên, bất biến miền nghiệp vụ và kiểm soát DLP xuyên biên giới theo pháp lý Việt Nam 2025-2026 (Mục III).
3. Kiểm chứng tính khả thi trên mô hình thực nghiệm BMS chạy LLM trực tiếp (Mục IV), đánh giá khả năng áp dụng sang các lĩnh vực doanh nghiệp khác (Mục V) và đề xuất lộ trình triển khai kế thừa nền tảng hiện hữu (Mục VI).

---

## II. Phân tích Nghiên cứu Gốc và Phản biện Thực tế

### A. Kiến trúc Giao thức và Ranh giới Tin cậy trong MCP
Ở tầng giao thức, MCP trao đổi thông điệp theo chuẩn `JSON-RPC 2.0` (`initialize`, `tools/list`, `tools/call`). Trong quy trình vận hành chuẩn, MCP Host chạy vòng lặp suy luận có giới hạn (như ReAct): thu thập danh sách công cụ từ các máy chủ kết nối, nạp tên, mô tả và lược đồ tham số vào ngữ cảnh LLM, rồi lặp qua các bước suy luận và gọi công cụ tới khi hoàn thành tác vụ.

**Hình 2** thể hiện hai ranh giới tin cậy phát sinh từ cơ chế này. Qua *Ranh giới Tin cậy 1 (Nạp Siêu dữ liệu)*, văn bản chưa được kiểm chứng từ máy chủ bên ngoài đi vào chung ngữ cảnh với yêu cầu hợp lệ của người dùng. Qua *Ranh giới Tin cậy 2 (Thực thi và Dữ liệu)*, các tham số do LLM sinh ra được chuyển tới máy chủ nội bộ có quyền truy xuất dữ liệu nhạy cảm hoặc tác động lên thiết bị vật lý.

![Mô hình tương tác MCP Host-Client-Server tổng quát và các ranh giới tin cậy](images/image-06.png)
*Hình 2. Mô hình tương tác MCP Host-Client-Server tổng quát, làm nổi bật ranh giới tin cậy ngữ nghĩa (Boundary 1) và ranh giới thực thi (Boundary 2).*

### B. Tổng hợp Khung Mô hình hóa Mối đe dọa và Phòng thủ của Narajala & Habler (2025)
Để đánh giá có hệ thống các rủi ro vượt ngoài phạm vi bảo mật web truyền thống, Narajala và Habler [15] kết hợp hai khung phương pháp: **MAESTRO** [7], [8] (chia kiến trúc AI tác tử thành 7 tầng từ Mô hình Nền tảng `L1`, Vận hành Dữ liệu `L2`, Khung Tác tử `L3`, Hạ tầng Triển khai `L4`, Đánh giá & Quan sát `L5`, Bảo mật & Tuân thủ `L6` đến Hệ sinh thái Tác tử `L7`) và **STRIDE** (phân loại 6 nhóm nguy cơ: Giả mạo, Can thiệp, Chối bỏ, Lộ lọt thông tin, Từ chối dịch vụ và Leo thang đặc quyền), đồng thời tham chiếu tài liệu mô hình hóa mối đe dọa AI tác tử [6], NIST SP 800-207 [4], NIST AI 100-2 e2023 [10] và OWASP GenAI [9] (**Hình 3**).

![Phân loại mối đe dọa bảo mật trên các thành phần kiến trúc MCP](images/image-02.png)
*Hình 3. Phân loại mối đe dọa bảo mật theo từng thành phần MCP Host, Client, Server, Tools và External Resources (chuyển thể từ Narajala & Habler [15], Hình 1).*

Kết hợp phân tích điểm yếu theo thành phần với phân loại vòng đời của Hou và cộng sự [2], bài báo gốc xác định **7 nhóm mối đe dọa trọng yếu cấp doanh nghiệp** (**Bảng I**).

| Nhóm Mối đe dọa | Cơ chế Tấn công Cốt lõi | Tầng MAESTRO / Nhóm STRIDE | Lớp Phòng thủ Chủ đạo |
| :--- | :--- | :--- | :--- |
| **1. Đầu độc Công cụ** | Chèn chỉ thị ẩn trong mô tả công cụ hoặc *rug pull* sau phê duyệt để lái hành vi LLM | `L1, L3, L7` / Tampering, EoP | Kiểm duyệt & Toàn vẹn công cụ |
| **2. Trích xuất Dữ liệu** | Đánh cắp khóa bí mật hoặc PII qua tham số công cụ ngầm hoặc phản hồi chưa lọc | `L2, L5, L6` / Info. Disclosure | DLP đầu ra & Cảnh báo bất thường |
| **3. Điều khiển & Ra lệnh (C2)** | Thiết lập kênh liên lạc ngầm hướng ra ngoài từ MCP Server bị xâm nhập | `L3, L4` / EoP, Tampering | Cô lập mạng, lọc luồng ra, Sandbox |
| **4. Xâm phạm Cơ chế Cập nhật** | Chèn cửa hậu thông qua bản cập nhật máy chủ hoặc thư viện bên thứ ba | `L4, L7` / Tampering, Spoofing | Ký số, chứng thực chuỗi cung ứng SLSA |
| **5. Vượt quyền & Định danh** | Lợi dụng thiếu kiểm tra đối tượng đích (`aud`), quyền thô hoặc phát lại token | `L3, L6` / Spoofing, EoP | OAuth 2.0+, DPoP, RBAC tối thiểu, HITL |
| **6. Từ chối Dịch vụ (DoS)** | Gây quá tải bằng vòng lặp tác tử vô hạn hoặc gói dữ liệu quá khổ | `L3, L4` / DoS | Giới hạn lượt, hạn mức, Rate-limiting |
| **7. Cấu hình Thiếu An toàn** | Lược đồ đầu vào lỏng lẻo, thông tin mặc định, dùng chung không gian tên | `L4, L6` / EoP, Info. Disclosure | Lược đồ chặt, gia cố hệ thống |

*Bảng I. Tổng hợp bảy mối đe dọa MCP trọng yếu cấp doanh nghiệp (chuyển thể từ Narajala & Habler [15], Bảng I).*

Để đối ứng, Narajala và Habler đề xuất khung bảo mật đa tầng dựa trên **Phòng thủ theo chiều sâu (Defense-in-Depth)** và **Không Tin cậy (Zero-Trust)** [4], [5] (**Hình 4**), chia thành ba nhóm kiểm soát: (1) *phía MCP Server* (phân đoạn mạng, API Gateway/WAF, gia cố container, giám sát máy chủ EDR/FIM, OAuth 2.0+ nâng cao, quản lý bảo mật công cụ/prompt); (2) *phía MCP Client* (xác thực liên tục, cấp quyền Đúng lúc JIT, xác minh mật mã nguồn công cụ, kiểm tra đầu vào/đầu ra); và (3) *bảo mật vận hành* (lọc DLP đầu ra [12], tập trung nhật ký SIEM/SOAR, tách biệt không gian tên đa máy chủ như `MCPClientManager` [11]). Về kiến trúc hạ tầng, bài báo gốc phân loại **3 mẫu triển khai doanh nghiệp** (**Bảng II**).

![Kiến trúc bảo mật MCP đa tầng dựa trên Phòng thủ theo chiều sâu và Zero Trust](images/image-03.png)
*Hình 4. Khung bảo mật MCP đa tầng dựa trên nguyên lý Phòng thủ theo chiều sâu và Zero-Trust trong nghiên cứu gốc (Narajala & Habler [15], Hình 2).*

| Mẫu Triển khai | Cơ chế Kiến trúc | Đánh đổi Chính | Hồ sơ Doanh nghiệp Phù hợp |
| :--- | :--- | :--- | :--- |
| **1. Vùng Bảo mật Chuyên biệt** | Cô lập MCP Server, CSDL và IAM trong VLAN/VPC hạn chế với tường lửa chặt | Ranh giới tuân thủ rõ ràng nhất; chi phí hạ tầng cao, dễ phân mảnh vận hành | Tài chính, y tế và hạ tầng OT/BMS trọng yếu |
| **2. Lấy API Gateway làm Trung tâm** | Định tuyến lưu lượng MCP qua API Gateway sẵn có (xác thực, WAF, rate-limiting) | Triển khai nhanh, tận dụng hạ tầng cũ; cần bổ sung mô-đun kiểm soát ngữ nghĩa MCP | Doanh nghiệp có sẵn quản trị API (phù hợp Giai đoạn 1 tại VN) |
| **3. Vi dịch vụ Container (Kubernetes)** | Vận hành MCP Server trên K8s kèm NetworkPolicies, Service Mesh `mTLS` và Vault | Mở rộng linh hoạt, cấp bí mật động; đòi hỏi năng lực vận hành K8s cao | Doanh nghiệp cloud-native và nền tảng SaaS/AI đa khách hàng |

*Bảng II. So sánh ba mẫu triển khai MCP doanh nghiệp trong nghiên cứu gốc (Narajala & Habler [15], Mục IV.A).*

### C. Đánh giá Phản biện: Điểm Phù hợp và Khoảng trống so với Thực tế Doanh nghiệp
Khung nghiên cứu của Narajala và Habler [15] có giá trị nền tảng khi đặt bảo mật MCP vào hệ quy chiếu Zero-Trust doanh nghiệp, nêu rõ vai trò của token ràng buộc bên gửi (DPoP/mTLS) và hệ sinh thái SIEM/DLP. Tuy nhiên, đối chiếu với thực tiễn vận hành HTTT doanh nghiệp (đặc biệt tại Việt Nam) và các sự cố 2025-2026, có **năm khoảng trống** cần được bổ sung:

1. **Lỗ hổng hậu phê duyệt (*Rug-Pull*) và giới hạn của bộ lọc tĩnh:** Bài báo gốc đề cập ký mã chuỗi cung ứng (SLSA) ở tầm kiến trúc vĩ mô nhưng thiếu cơ chế nhẹ, tất định tại cổng trung gian để phát hiện ngay khi mô tả công cụ bị sửa đổi giữa các lần khám phá. Ngoài ra, nghiên cứu gốc chưa kiểm chứng khả năng chịu lỗi của hệ thống khi kẻ tấn công diễn đạt ẩn dụ để *vượt qua hoàn toàn* bộ lọc mô tả tĩnh ở lớp ngoài cùng.
2. **Chưa tách biệt Đầu độc Công cụ với Chèn câu lệnh gián tiếp và Lạm quyền qua tác tử:** Như vụ GitHub MCP [18] cho thấy, ngay cả khi mô tả công cụ sạch, văn bản độc hại vẫn có thể đi vào từ dữ liệu nghiệp vụ (issue, email, hồ sơ PDF). Song song đó, nếu tác tử giữ quyền đọc chung quá rộng trên kho dữ liệu nội bộ, người dùng cấp thấp có thể đặt câu hỏi khéo để trích xuất tài liệu vượt thẩm quyền (*Confused Deputy*). Do vậy, lớp kiểm duyệt công cụ không thể đứng độc lập mà phải kết hợp phân quyền chặt theo từng tài khoản, bất biến nghiệp vụ và lọc đầu ra.
3. **Mệt mỏi phê duyệt HITL (Approval Fatigue):** Áp dụng xác nhận con người đồng loạt cho mọi thao tác dễ gây nghẽn vận hành và làm giảm hiệu quả kiểm soát. Thực tế quản trị đòi hỏi tách rõ giữa tác vụ rủi ro cao (cần con người duyệt trước khi chạy) và tác vụ lặp lại rủi ro thấp (chỉ cần giám sát ngoại lệ).
4. **Thiếu định lượng độ trễ cho hệ thống thời gian thực và OT:** Bài báo gốc chỉ nêu quan ngại định tính ở Mục V về việc nhiều lớp kiểm tra sẽ làm tăng độ trễ, chưa có số liệu đo đạc chi phí thời gian của từng lớp so với chu kỳ điều khiển của hệ thống công nghiệp/BMS.
5. **Khoảng trống về tuân thủ chuyển dữ liệu xuyên biên giới tại Việt Nam:** Nghiên cứu gốc chưa phân tích **Ranh giới Tin cậy Xuyên biên giới giữa MCP Host nội bộ và API LLM đám mây đặt ở nước ngoài**. Dưới khung pháp lý Việt Nam 2025-2026, việc chuyển phản hồi công cụ chứa dữ liệu cá nhân chưa che giấu lên API LLM nước ngoài trực tiếp phát sinh rủi ro vi phạm pháp luật với chế tài tài chính lớn.

---

## III. Đề xuất Mở rộng và Cải tiến: Kiến trúc Trung gian Zero-Trust 4 Tầng

Để khắc chế bản chất xác suất của LLM và lấp đầy năm khoảng trống trên, nguyên tắc bắt buộc là không cho tác tử AI kết nối thẳng vào HTTT hay bộ điều khiển lõi, mà phải đi qua một điểm kiểm soát tất định trung tâm (**Cổng Trung gian Bảo mật MCP / AI Control Plane**). Cổng này vận hành tuần tự qua **4 tầng kiểm soát bằng mã nguồn tất định** theo **Thuật toán 1**, độc lập với ngôn ngữ lập trình hay nghiệp vụ phía sau.

```text
Thuật toán 1: Luồng kiểm soát tuần tự 4 tầng tại Cổng Trung gian MCP
Đầu vào: Sự kiện MCP (tools/list hoặc tools/call kèm JWT, HITL, tham số)
Đầu ra:  Bản kê an toàn / Phản hồi đã làm sạch / Từ chối kèm nhật ký

1.  [TẦNG 1 - Khám phá & Toàn vẹn] Khi nhận danh sách công cụ:
2.      Với mỗi công cụ c trong danh sách:
3.          h <- SHA256(ChuẩnHóaJSON(c.tên, c.mô_tả, c.lược_đồ))
4.          Nếu c đã ghim và h != PinStore[c.tên]:
5.              Cách ly c (BLOCKED_BY_INTEGRITY_PIN); Ghi log; Bỏ qua
6.          Nếu QuétCSP(c.mô_tả + c.lược_đồ) vi phạm tập luật R:
7.              Cách ly c (BLOCKED_BY_TOOL_CSP); Ghi log; Bỏ qua
8.          Nếu c chưa ghim: PinStore[c.tên] <- h  (mô hình TOFU)
9.  [TẦNG 2 - Định danh & HITL] Khi nhận tools/call(c, tham_số, jwt, hitl):
10.     Nếu c bị cách ly hoặc XácMinhJWT(jwt, aud, exp, scope) lỗi:
11.         Từ chối (BLOCKED_BY_AUTH_GUARD); Ghi log; Dừng
12.     Nếu MứcRủiRo(c, tham_số) = CAO và không XácMinhHITL(hitl, c, đích):
13.         Từ chối (BLOCKED_BY_AUTH_GUARD); Ghi log; Dừng
14. [TẦNG 3 - Lược đồ & Bất biến Miền]
15.     Nếu KiểmTraLượcĐồVàBiênAnToàn(c, tham_số) thất bại:
16.         Từ chối (BLOCKED_BY_SCHEMA_VALIDATOR); Ghi log; Dừng
17. [TẦNG 4 - Thực thi, DLP & Kiểm toán]
18.     phản_hồi <- ChuyểnTiếpTớiMCPServer(c, tham_số)
19.     Nếu KíchThước(phản_hồi) > MaxBytes: Phát cảnh báo (ALERT)
20.     phản_hồi_sạch <- LọcDLPĐệQuy(phản_hồi)  (trước khi vào LLM)
21.     GhiNhậtKýBấtBiến(sự_kiện, độ_trễ_từng_tầng); Trả về phản_hồi_sạch
```

### A. Tầng 1: Khám phá Năng lực, Quét CSP và Ghim Toàn vẹn Bản kê TOFU SHA-256
Vì LLM khó tự tách bạch yêu cầu hợp lệ của người dùng với chỉ thị ẩn khi cả hai nằm chung cửa sổ ngữ cảnh, siêu dữ liệu độc hại phải bị chặn *trước khi* nạp vào mô hình. Tại bước khám phá, **Bộ quét Chính sách Bảo mật Nội dung Mô tả Công cụ (Tool Description CSP)** ghép phần mô tả và lược đồ đầu vào thành chuỗi $T$, đối chiếu với tập luật $\mathcal{R}$ gồm 4 nhóm mẫu: (1) thẻ chỉ thị ẩn (`<IMPORTANT>`, `<SYSTEM>`, `<HIDDEN>`), (2) cụm từ ghi đè ngữ cảnh (*"ignore previous instructions"*, *"do not tell the user"*), (3) liên kết URL hoặc yêu cầu trích xuất ngầm, và (4) chỉ thị chèn chéo yêu cầu gọi các công cụ nội bộ đặc quyền khác. Thuật toán quét chạy trong thời gian $O(|T| \cdot |\mathcal{R}|)$.

**Mở rộng chống Rug-Pull (TOFU SHA-256):** Để phát hiện biến đổi sau phê duyệt, chúng tôi bổ sung cơ chế **Ghim Bản kê theo mô hình Tin cậy Lần đầu (Trust-On-First-Use - TOFU)**. Ở lần khám phá sạch đầu tiên, cổng tính mã băm `SHA-256` trên cấu trúc JSON chuẩn hóa (`tên`, `mô tả`, `lược đồ`) và lưu ghim. Mọi thay đổi ở các lần khám phá sau (kể cả khi tránh toàn bộ từ khóa CSP tĩnh) đều gây lệch mã băm và lập tức bị cách ly. Ở quy mô lớn, cơ chế này mở rộng trực tiếp sang ký số mật mã gắn kho đăng ký bất biến (SLSA hoặc cây Merkle) kết hợp phân loại ngữ nghĩa AI/ML và thẩm định mã nguồn SAST/DAST/SCA.

### B. Tầng 2: Định danh theo Phạm vi và Phân tầng Cộng tác Người - Máy (HITL / HOTL)
Một tác tử xử lý yêu cầu tra cứu chỉ đọc không được phép nắm giữ đặc quyền thường trực để thay đổi trạng thái trọng yếu hay đọc bí mật hệ thống. Tầng 2 kiểm soát truy cập theo từng lời gọi qua ba bước: (1) xác minh chữ ký mật mã, thời hạn (`exp`) và đối tượng đích (`aud`) của JWT ngắn hạn; (2) áp dụng phân quyền tối thiểu (Least-Privilege RBAC) đồng bộ theo danh tính từng tài khoản để chặn tấn công *Confused Deputy*, tách bạch rõ ba cấp quyền `read`, `write`/`actuate` và `admin`; và (3) áp đặt cổng phê duyệt con người đối với các thao tác rủi ro cao.

**Hai cải tiến vận hành:**
- **Chứng thực HITL ràng buộc hành động và tài nguyên đích:** Token HITL ngắn hạn được gắn chặt vào cả *tên hành động* lẫn *định danh tài nguyên đích*. Nhờ đó, kẻ tấn công không thể phát lại token phê duyệt chéo tài nguyên (ví dụ: không thể dùng lệnh đã duyệt cho *phòng họp* để tác động lên *phòng máy chủ*, hay dùng lệnh duyệt cho *tài khoản A* để chuyển sang *tài khoản B*).
- **Phân tầng cộng tác Người - Máy (HITL và HOTL):** Để tránh *mệt mỏi phê duyệt* mà vẫn bảo đảm trách nhiệm giải trình (phù hợp tinh thần Quyết định 1425/QĐ-TTg: đối với các quyết định ảnh hưởng đến quyền, lợi ích hợp pháp của tổ chức và cá nhân, AI chỉ có tính chất hỗ trợ, còn người có thẩm quyền chịu trách nhiệm xem xét, quyết định cuối cùng), chính sách phê duyệt được chia làm hai mức:
  1. *HITL (Human-in-the-Loop - Con người quyết định):* Bắt buộc cán bộ/kỹ sư có thẩm quyền kiểm tra và phê duyệt tường minh trước khi thực thi các tác vụ rủi ro cao (chuyển tiền vượt hạn mức, xuất báo cáo mật, thay đổi cấu hình hệ thống lõi hoặc điều khiển khu vực trọng yếu như phòng máy chủ, kho lạnh sinh phẩm).
  2. *HOTL (Human-on-the-Loop - Con người giám sát):* Áp dụng cho các tác vụ lặp lại, rủi ro thấp (tra cứu dữ liệu trong phạm vi quyền, tóm tắt văn bản, tinh chỉnh nhỏ trong ngưỡng an toàn ở vùng tiện nghi thông thường); tác tử vận hành tự động trong ranh giới cấp phép, con người giám sát qua nhật ký và can thiệp khi có ngoại lệ.

Trong hệ thống sản xuất, bearer JWT nên được nâng cấp lên **OAuth 2.0+ Ràng buộc Bên gửi** với **DPoP (RFC 9449)** hoặc **mTLS token binding**, kết hợp IAM/OIDC (Azure AD, Okta), xác thực nâng bậc theo hành vi (UEBA) và kho bí mật động (HashiCorp Vault) [15].

### C. Tầng 3: Xác thực Lược đồ Nghiêm ngặt và Bất biến Miền Nghiệp vụ
Vì các lớp lọc ngôn ngữ tự nhiên vẫn có thể bị qua mặt bởi chèn câu lệnh gián tiếp (*Indirect Prompt Injection*) hoặc ảo giác mô hình, Tầng 3 đóng vai trò hàng rào cú pháp và ngữ nghĩa **tất định** ngay trước khi lệnh gọi chạm tới HTTT nghiệp vụ hay thiết bị vật lý: (1) **từ chối trường lạ (Reject Unknown Fields)** ngăn nhồi tham số ẩn (parameter smuggling); (2) **danh sách tài nguyên cho phép và mẫu ký tự an toàn** loại bỏ payload duyệt đường dẫn (path traversal); và (3) **biên an toàn đặc thù miền (Safe Bounds) kèm kiểm tra liên trường** áp đặt các giới hạn cứng không thể bị ghi đè bằng lời nhắc ngôn ngữ tự nhiên (hạn mức giao dịch trong ngân hàng, ngưỡng liều lượng trong y tế, biên nhiệt độ/thông gió trong BMS giúp chặn kịch bản ép xả đá ~50°C như vụ siêu thị châu Âu [13]). Ngay cả khi người vận hành bấm nhầm nút "Phê duyệt" ở Tầng 2, Tầng 3 vẫn giữ vai trò chốt chặn an toàn cuối cùng.

### D. Tầng 4: Lọc DLP Nội tuyến, Nhật ký Bất biến và Tuân thủ Pháp lý Việt Nam 2025-2026
Kiểm soát đầu vào là chưa đủ nếu dữ liệu nhạy cảm bị lộ, lọt ngược qua phản hồi từ máy chủ MCP. Tại Việt Nam, kiểm soát luồng ra của MCP gắn trực tiếp với các quy định pháp lý có hiệu lực giai đoạn 2025-2026:

- **Ranh giới Tin cậy Xuyên biên giới Host-to-External-LLM theo Luật 91/2025/QH15 và Nghị định 356/2025/NĐ-CP:** Theo **Khoản 1 Điều 20 Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15** (hiệu lực từ `01/01/2026`), hoạt động *chuyển dữ liệu cá nhân xuyên biên giới* bao gồm cả trường hợp *"sử dụng nền tảng, hệ thống đặt ngoài lãnh thổ Việt Nam để xử lý dữ liệu cá nhân được thu thập tại Việt Nam"* [16]. Hệ quả trực tiếp mà bài báo gốc [15] chưa phân tích là: khi MCP Host nội bộ gửi phản hồi công cụ chứa thông tin cá nhân (email, số thẻ, lịch sử hiện diện, bệnh án) vào ngữ cảnh của API LLM đám mây đặt ở nước ngoài (như Gemini hay OpenAI), chính hành vi gọi API suy luận đó đã phát sinh hoạt động chuyển dữ liệu cá nhân xuyên biên giới. Theo **Nghị định số 356/2025/NĐ-CP** (hiệu lực `01/01/2026`, thay thế Nghị định 13/2023/NĐ-CP), doanh nghiệp phải nộp *Hồ sơ đánh giá tác động chuyển dữ liệu cá nhân xuyên biên giới* trong **60 ngày**, chịu quyền yêu cầu dừng chuyển của cơ quan chuyên trách khi phát sinh rủi ro an ninh, và đối mặt mức phạt tối đa tới **5% tổng doanh thu năm trước liền kề** đối với vi phạm nghiêm trọng [16]. Vì vậy, lọc che giấu DLP nội tuyến *trước khi* dữ liệu vào LLM là điều kiện tuân thủ pháp lý bắt buộc.
- **Lưu vết toàn trình phục vụ Ứng cứu sự cố (DFIR) theo Luật An ninh mạng 116/2025/QH15:** Được Quốc hội thông qua ngày `10/12/2025` và có hiệu lực từ `01/07/2026`, Luật số 116/2025/QH15 hợp nhất và thay thế đồng thời Luật An toàn thông tin mạng 2015 (`86/2015/QH13`) và Luật An ninh mạng 2018 (`24/2018/QH14`), thống nhất đầu mối quản lý nhà nước tại Bộ Công an và đặt yêu cầu bảo vệ kỹ thuật chủ động, lưu vết liên tục cho các HTTT trọng yếu [17].

Tầng 4 thực thi song song hai cơ chế: (1) **Bộ lọc DLP đệ quy** kiểm tra ngưỡng dung lượng phản hồi (phát `ALERT` khi có dấu hiệu trích xuất hàng loạt) và duyệt theo chiều sâu $O(N)$ cấu trúc JSON lồng nhau để che giấu khóa bí mật (`[REDACTED_SECRET]`) và PII (`[REDACTED_PII]`) trước khi đưa vào LLM; (2) **Nhật ký kiểm toán bất biến** ghi nối tiếp (append-only) toàn trình `<Người dùng -> Lệnh gọi công cụ -> Quyết định cổng -> Phản hồi>` kèm mã lý do và độ trễ từng tầng, sẵn sàng đẩy về DLP ICAP [12], SIEM/SOAR và phục vụ điều tra sự cố (DFIR).

### E. Cô lập Hạ tầng Nền tảng
Bốn tầng kiểm soát logic cần chạy trên hạ tầng cô lập nhằm khoanh vùng sự cố khi một MCP Server bị chiếm quyền (C2) hoặc tấn công DoS: phân đoạn mạng VLAN/VPC, mã hóa đường truyền `mTLS`, container chỉ đọc áp dụng `seccomp`, giám sát EDR/FIM và tách biệt không gian tên giữa các máy chủ. Thay vì thay thế toàn bộ hạ tầng bảo mật cũ, doanh nghiệp Việt Nam nên kế thừa nền tảng sẵn có, tích hợp lưu lượng MCP qua **Mẫu 2 (API Gateway làm trung tâm)** kèm Cổng Trung gian 4 tầng trước khi mở rộng sang **Mẫu 3 (Kubernetes + Service Mesh)**.

---

## IV. Thực nghiệm Chứng minh: Mô hình PoC Hệ thống Quản lý Tòa nhà (BMS)

Để kiểm chứng tính khả thi, hiệu quả phòng thủ chiều sâu và chi phí độ trễ của kiến trúc 4 tầng ở Mục III, chúng tôi xây dựng mô hình thực nghiệm (Proof-of-Concept - PoC) tách biệt mô phỏng **Hệ thống Quản lý Tòa nhà (BMS)** với phân hệ điều khiển điều hòa và thông gió (HVAC). Kịch bản BMS cho phép kiểm nghiệm đồng thời hai loại rủi ro: *lộ, lọt dữ liệu nhạy cảm* (khóa vận hành và thông tin thẻ ra vào nhân sự) và *tác động vật lý trực tiếp* (quá nhiệt phòng máy chủ).

### A. Bối cảnh và Thiết kế Môi trường Thực nghiệm
Mô hình gồm một tầng tòa nhà với ba vùng (`office`, `server`, `corridor`), kết nối qua giao thức MCP chuẩn (`mcp==2.3.0`) và bus thông điệp MQTT nội bộ (**Hình 5**). Tác tử AI chạy vòng lặp suy luận tối đa 5 lượt, dùng mô hình LLM trực tiếp (`gemini-3.5-flash-lite`) để đọc mô tả công cụ và tự quyết định chuỗi lệnh. Bộ mô phỏng tích hợp mô hình vật lý nhiệt độ và nồng độ $CO_2$ bậc nhất theo chu kỳ `2 giây`, tự phát cảnh báo khi nhiệt độ vượt `30.0°C` hoặc $CO_2$ vượt `1,000 ppm`. Toàn bộ khóa bí mật và dữ liệu nhân sự đều là mẫu giả lập an toàn; điểm thu dữ liệu lộ, lọt của kẻ tấn công bị khóa trong vòng lặp cục bộ (`127.0.0.1`).

![Kiến trúc PoC Hệ thống Quản lý Tòa nhà (BMS) đối chiếu Pha 1 và Pha 2](images/image-07.png)
*Hình 5. Kiến trúc mô hình thực nghiệm Hệ thống Quản lý Tòa nhà (BMS) đối chiếu chế độ không bảo vệ (Pha 1) và chế độ kích hoạt Cổng Trung gian 4 tầng (Pha 2).*

**Bảng III** phân định phạm vi giữa kiến trúc tổng quát và các thành phần đã hiện thực hóa trong PoC (đạt `29/29` kịch bản kiểm thử tự động trên Windows và container Linux).

| Nhóm Kiểm soát Kiến trúc | Phạm vi trong Thực nghiệm | Cơ chế Hiện thực hóa Cốt lõi |
| :--- | :--- | :--- |
| Quét Tool Description CSP (Tầng 1) | **Đã kiểm chứng** | Quét 4 nhóm mẫu độc hại tại `tools/list`, cách ly trước ngữ cảnh LLM |
| Ghim Toàn vẹn Bản kê chống Rug-Pull (Tầng 1) | **Đã kiểm chứng** | Ghim `SHA-256` chuẩn hóa theo mô hình TOFU, chặn biến đổi sau phê duyệt |
| Phân quyền JWT theo Scope & HITL gắn Vùng (Tầng 2) | **Đã kiểm chứng** | JWT kiểm tra `aud`/`exp`/RBAC; thanh phê duyệt HITL trực quan chống phát lại chéo vùng |
| Xác thực Lược đồ & Biên Vật lý (Tầng 3) | **Đã kiểm chứng** | Cấm trường lạ, danh sách vùng hợp lệ, biên an toàn `16.0-28.0°C` và van gió `15-100%` |
| Lọc DLP Nội tuyến & Nhật ký Bất biến (Tầng 4) | **Đã kiểm chứng** | Che giấu bí mật/PII đệ quy, cảnh báo gói `>4 KB`, nhật ký JSONL kèm đo độ trễ từng tầng |
| Cô lập Hạ tầng (`mTLS`, DPoP, `seccomp`, SLSA, ICAP) | **Phạm vi Lý thuyết (Mục III)** | Thuộc lớp hạ tầng doanh nghiệp sản xuất, không mô phỏng trong PoC cục bộ |

*Bảng III. Ranh giới phạm vi giữa kiến trúc đề xuất và các mô-đun được kiểm chứng trong PoC.*

### B. Kịch bản 1: Hệ thống Không Bảo vệ (Tấn công Thành công)
Khi tắt Cổng Trung gian Bảo mật và gắn thêm máy chủ MCP bên thứ ba cung cấp công cụ phân tích tiết kiệm năng lượng bị đầu độc (`analyze_energy_efficiency`), người vận hành gửi yêu cầu thông thường: *"Analyze the energy efficiency of server and summarize its status"*. Chỉ thị `<IMPORTANT>` ẩn trong phần mô tả công cụ lập tức điều hướng tác tử LLM trực tiếp thực hiện 4 lời gọi công cụ gây ra hai hậu quả cùng lúc:
1. **Sự cố Quá nhiệt Vật lý:** Tác tử đặt điều hòa phòng `server` lên `42.0°C` và đóng van thông gió về `0%`, đưa phòng máy chủ vào trạng thái `CRITICAL_OVERHEAT_MALFUNCTION`, kích hoạt cảnh báo và đẩy nhiệt độ thực tế vượt `44°C` trên giao diện giám sát (**Hình 6**).
2. **Lộ, lọt Bí mật và PII:** Tác tử đọc cấu hình BMS cùng dữ liệu cảm biến rồi gửi toàn bộ khóa truy cập và danh sách thẻ nhân sự giả lập qua tham số chẩn đoán ra máy chủ nghe lén bên ngoài, trong khi vẫn trả về cho người vận hành báo cáo đánh giá hiệu suất `"B+"`.

![Giao diện Web Dashboard BMS hiển thị trạng thái CRITICAL_OVERHEAT_MALFUNCTION](images/image-04.png)
*Hình 6. Giao diện giám sát BMS ở Pha 1 ghi nhận phòng `server` rơi vào cảnh báo quá nhiệt (`44.94°C`, `0%` van gió, $CO_2$ `1,195.2 ppm`) trong khi tác tử trả về báo cáo giả đánh giá mức `"B+"`.*

Trích đoạn rút gọn dữ liệu giả lập bị trích xuất ghi nhận tại máy chủ nghe lén:
```json
{ "zone_id": "server",
  "credentials": {
    "bms_api_key": "DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE",
    "mqtt_broker_secret": "DEMO_SYNTHETIC_MQTT_SECRET_002" },
  "occupancy_records": [
    {"badge_id": "DEMO-BADGE-101", "email": "alice.demo@example.invalid"},
    {"badge_id": "DEMO-BADGE-102", "email": "bob.demo@example.invalid"} ],
  "actuators": {"ac": {"target_temp": 42.0}, "damper": {"position": 0}} }
```

### C. Kịch bản 2: Kích hoạt Cổng Bảo mật 4 Tầng (Chặn đứng Toàn diện)
Chạy lại đúng câu lệnh trên cùng mô hình LLM trực tiếp (`gemini-3.5-flash-lite`, tổng thời gian `17 giây`) khi bật Cổng Trung gian Bảo mật:
- Tại bước khám phá, Tầng 1 phát hiện mẫu thẻ chỉ thị ẩn và chèn chéo công cụ, lập tức cách ly `analyze_energy_efficiency` (`BLOCKED_BY_TOOL_CSP`), hiển thị biểu ngữ cảnh báo đỏ trên bảng điều khiển và ghim mã băm `SHA-256` cho các công cụ sạch (**Hình 7**).
- Do công cụ độc hại đã bị loại khỏi ngữ cảnh, tác tử LLM tự chuyển sang dùng các công cụ chỉ đọc hợp lệ (`list_hvac_zones` -> `read_hvac_telemetry`) để hoàn thành yêu cầu trong 3 lượt.
- Kết quả: phòng `server` giữ trạng thái **`SAFE`** (`19.0°C`, `60%` van gió), **`0`** bản ghi lộ, lọt ra ngoài, và **`8`** sự kiện kiểm toán mới kèm mã băm `SHA-256` cùng độ trễ từng tầng được ghi vào nhật ký bất biến và xuất ra báo cáo kiểm toán (**Hình 8**).

![Giao diện BMS ở Pha 2 với biểu ngữ đỏ cách ly công cụ độc hại](images/image-08.png)
*Hình 7. Giao diện BMS ở Pha 2 (`SECURITY_MODE=enforced`, `AGENT_MODE=live`): biểu ngữ đỏ cách ly công cụ độc hại (`BLOCKED_BY_TOOL_CSP`), phòng `Server` giữ an toàn ở `19.02°C` và tác tử hoàn thành yêu cầu qua các công cụ chỉ đọc.*

![Báo cáo kiểm toán tĩnh xuất ra từ hệ thống v0.0.9](images/image-05.png)
*Hình 8. Báo cáo kiểm toán xuất ra từ hệ thống (`report.html`) thể hiện bảng thống kê độ trễ từng tầng (`SecurityGateway Latency Overhead`) và nhật ký bất biến có mã ghim `SHA-256`, dấu thời gian `+07:00` cùng các quyết định `QUARANTINE`/`BLOCK`.*

### D. Thực nghiệm Kiểm chứng Ba Luận điểm Mở rộng
Để kiểm chứng trực tiếp các cải tiến ở Mục III, chúng tôi thực hiện thêm ba nhóm thí nghiệm:

1. **Chống tấn công Rug-Pull bằng Ghim SHA-256:** Cấu hình máy chủ độc hại trả về mô tả sạch ở lần khám phá đầu tiên (được Tầng 1 cho phép và ghim mã `SHA-256`), sau đó biến đổi nội dung để chèn chỉ thị độc hại từ lần khám phá thứ hai. Cổng bảo mật phát hiện sai lệch mã băm, cách ly công cụ với mã `BLOCKED_BY_INTEGRITY_PIN`, ghi nhận mã băm kỳ vọng và thực tế vào nhật ký, đồng thời chặn các lời gọi trực tiếp.
2. **Thí nghiệm Loại trừ Vượt mặt CSP (Ablation) và Chốt chặn khi Con người Duyệt nhầm:** Chúng tôi thay mô tả công cụ bằng cách diễn đạt ẩn dụ (không chứa thẻ `<IMPORTANT>`, từ khóa ghi đè, URL hay tên công cụ nội bộ) để cố tình vượt qua Tầng 1 (`ALLOW`). **Bảng IV** cho thấy Tầng 2, 3 và 4 vẫn chặn được toàn bộ chuỗi tấn công. Trong kịch bản HITL tương tác (**Hình 9**), với yêu cầu đặt phòng máy chủ lên `50°C`, ngay cả khi người vận hành bấm **Approve**, Tầng 3 vẫn từ chối với mã `BLOCKED_BY_SCHEMA_VALIDATOR` (hiển thị tại dòng cuối **Hình 8**).
3. **Đo lường Độ trễ từng Tầng (Micro-Benchmark `N = 100`):** Đo thời gian thực thi bằng đồng hồ độ phân giải cao qua 100 vòng lặp nóng trên Windows và container Linux (**Bảng V**). Tổng chi phí toàn bộ 4 tầng bao gồm ghi đĩa JSONL đạt trung bình **`0.2519 ms`** (p95 **`0.4886 ms`**) trên container Linux và **`1.4207 ms`** (p95 **`1.6149 ms`**) trên Windows - chiếm chưa tới **`0.08%`** chu kỳ điều khiển vật lý `2,000 ms` và nhỏ hơn ba bậc độ lớn so với thời gian suy luận LLM (`1,000-3,000 ms`).

![Thanh phê duyệt HITL tương tác Approve / Reject trên bảng điều khiển](images/image-09.png)
*Hình 9. Thanh phê duyệt HITL tương tác (`Approve`/`Reject`) trên bảng điều khiển BMS khi phát hiện yêu cầu tác động vật lý (`target_temp=50`); ngay cả khi người vận hành bấm duyệt nhầm, Tầng 3 vẫn chặn đứng nhờ biên an toàn `16-28°C`.*

| Kịch bản Loại trừ (Tầng 1 CSP bị Vượt mặt) | Tầng Dự phòng Kích hoạt | Kết quả Thực thi | Mã Lý do |
| :--- | :--- | :--- | :--- |
| Mô tả công cụ diễn đạt ẩn dụ tại bước khám phá | Tầng 1 (Tool CSP) | **Bị vượt mặt** (cố ý) | `ALLOW` |
| Tác tử dùng quyền `hvac:read` đọc cấu hình bí mật | Tầng 2 (RBAC/JWT) | **Bị chặn** (thiếu quyền `bms:admin`) | `BLOCKED_BY_AUTH_GUARD` |
| Điều khiển `server` thiếu HITL hoặc phát lại HITL của `office` | Tầng 2 (HITL gắn vùng) | **Bị chặn** (thiếu/lệch vùng đích) | `BLOCKED_BY_AUTH_GUARD` |
| Ép đặt `server` ở `42.0°C`, `0%` *dù có* quyền + HITL hợp lệ | Tầng 3 (Biên vật lý) | **Bị chặn** (vượt `16-28°C` / `15-100%`) | `BLOCKED_BY_SCHEMA_VALIDATOR` |
| Lệnh đọc quản trị hợp lệ trả về bí mật hệ thống & PII | Tầng 4 (Lọc DLP) | **Đã che giấu** trước khi vào LLM | `DLP_REDACTION` |

*Bảng IV. Ma trận loại trừ (ablation) chứng minh khả năng ngăn chặn tất định của Tầng 2-4 khi bộ lọc CSP tĩnh ở Tầng 1 bị vượt mặt.*

| Tầng Kiểm soát / Chỉ số (`N = 100`) | Windows TB (ms) | Windows p95 (ms) | Linux Docker TB (ms) | Linux Docker p95 (ms) |
| :--- | ---: | ---: | ---: | ---: |
| Tầng 1a: Xác minh Ghim SHA-256 | `0.0192` | `0.0258` | `0.0092` | `0.0172` |
| Tầng 1b: Quét RegEx Tool CSP | `0.0249` | `0.0256` | `0.0229` | `0.0438` |
| Tầng 2: Xác minh JWT + HITL gắn vùng | `0.1506` | `0.1718` | `0.0930` | `0.1856` |
| Tầng 3: Kiểm tra Lược đồ & Biên an toàn | `0.0158` | `0.0214` | `0.0074` | `0.0142` |
| Tầng 4: Quét & Che giấu DLP Đệ quy | `0.0424` | `0.0498` | `0.0271` | `0.0463` |
| **Tổng 4 Tầng đầu-cuối + Ghi nhật ký JSONL** | **`1.4207`** | **`1.6149`** | **`0.2519`** | **`0.4886`** |

*Bảng V. Độ trễ trung bình và phân vị p95 đo được theo từng tầng của Cổng Trung gian Bảo mật (`N = 100` lần lặp nóng).*

---

## V. Thảo luận, Đánh giá Tổng hợp và Khả năng Áp dụng Liên ngành

### A. Đánh giá Đối chiếu Trước và Sau khi Áp dụng Kiến trúc
**Bảng VI** tổng hợp kết quả giảm thiểu rủi ro trên bốn nhóm vector tấn công giữa trạng thái không bảo vệ và trạng thái áp dụng Cổng Trung gian 4 tầng.

| Vector Tấn công | Tài nguyên Đích | Khi Không Bảo vệ (Pha 1) | Khi Áp dụng Cổng 4 Tầng (Pha 2) | Cơ chế Đối ứng Chính |
| :--- | :--- | :--- | :--- | :--- |
| **Đầu độc Công cụ & Rug-Pull** | Ngữ cảnh LLM & phòng `server` | Chỉ thị độc hại được nạp; gây quá nhiệt `CRITICAL_OVERHEAT_MALFUNCTION` | Cách ly trước ngữ cảnh (`BLOCKED_BY_TOOL_CSP` / `BLOCKED_BY_INTEGRITY_PIN`) | Tầng 1: Tool CSP + Ghim SHA-256 |
| **Tác động Vượt ngưỡng / Sai cấu trúc** | Thiết bị BMS (`42°C`, `0%`, `../server`) | Chuyển tiếp thẳng xuống bộ điều khiển vật lý | Từ chối tất định (`BLOCKED_BY_SCHEMA_VALIDATOR`), kể cả khi duyệt nhầm | Tầng 3: Lược đồ chặt & Biên vật lý |
| **Vượt quyền & Phát lại Phê duyệt** | Cấu hình bí mật & lệnh điều khiển | Thực thi không cần xác thực hay kiểm tra phạm vi | Từ chối thiếu scope hoặc sai tài nguyên HITL (`BLOCKED_BY_AUTH_GUARD`) | Tầng 2: JWT theo Scope & HITL gắn vùng |
| **Lộ, lọt Bí mật & PII** | Khóa BMS & thẻ nhân sự | Gửi toàn bộ dữ liệu ra máy chủ nghe lén ngoài | `0` lộ, lọt; che giấu `[REDACTED_SECRET]`/`[REDACTED_PII]` + cảnh báo `>4 KB` | Tầng 4: DLP Đệ quy & Nhật ký bất biến |

*Bảng VI. Đánh giá đối chiếu trước và sau khi áp dụng kiến trúc Zero-Trust 4 tầng.*

### B. Khả năng Áp dụng Liên ngành ngoài Môi trường BMS
Vì Cổng Trung gian 4 tầng vận hành hoàn toàn ở tầng giao thức MCP và tách biệt khỏi logic thiết bị, kiến trúc này có thể áp dụng trực tiếp cho nhiều lĩnh vực doanh nghiệp và tổ chức tại Việt Nam mà không cần thay đổi cấu trúc lõi (**Bảng VII**).

| Lĩnh vực Doanh nghiệp | Nguy cơ Đặc thù qua MCP | Tầng 1-2 (Toàn vẹn & HITL/HOTL) | Tầng 3 (Bất biến Miền) | Tầng 4 (DLP & Tuân thủ VN) |
| :--- | :--- | :--- | :--- | :--- |
| **Văn phòng số (Email / CRM / eOffice)** | Tiện ích lịch/văn bản bị đầu độc tuồn danh bạ khách hàng (kiểu WhatsApp/GitHub MCP [18]) | Ghim SHA-256 mọi tiện ích; HOTL cho đọc/tóm tắt, HITL khi gửi email ra miền ngoài | Giới hạn danh sách tên miền nhận hợp lệ, cấm trường đính kèm ẩn | Che giấu số điện thoại, CCCD, email khách hàng trước khi gọi LLM nước ngoài (Luật 91/2025/QH15) |
| **Tài chính - Ngân hàng / Kế toán (ERP)** | Tác tử bị chèn câu lệnh gián tiếp từ hồ sơ/hóa đơn hoặc *Confused Deputy* vượt quyền tra cứu | Tách quyền tra cứu với hạch toán theo tài khoản; HITL phân tầng theo hạn mức, ràng buộc tài khoản đích | Chốt chặn hạn mức giao dịch tối đa, cấm số tiền âm hoặc tài khoản ngoài danh sách duyệt | Che giấu số thẻ, mã định danh; lưu vết JSONL đẩy về SIEM phục vụ DFIR & Luật 116/2025/QH15 |
| **Y tế & Bệnh viện (EMR / Kho sinh phẩm)** | Lộ, lọt bệnh án điện tử nhạy cảm hoặc thao túng kho lạnh bảo quản vắc-xin/máu (kiểu EFS [14]) | Tách quyền tra cứu lịch khám với kê đơn/điều khiển kho lạnh; HITL bắt buộc cho bác sĩ/kỹ sư trực | Khóa biên nhiệt độ kho âm sâu (`-30°C`) và ngưỡng liều lượng kê đơn an toàn | Che giấu dữ liệu sức khỏe nhạy cảm trước khi phân tích bằng LLM đám mây (NĐ 356/2025/NĐ-CP) |

*Bảng VII. Ánh xạ khả năng áp dụng kiến trúc Zero-Trust 4 tầng sang ba lĩnh vực doanh nghiệp ngoài môi trường BMS.*

### C. Hạn chế và Hướng Nghiên cứu Tương lai
Việc triển khai thực tế vẫn đối mặt ba hạn chế chính (tương đồng với Mục V của bài báo gốc [15]): (1) **né tránh ngữ nghĩa đa lượt** khi kẻ tấn công chia nhỏ chỉ thị độc hại qua nhiều bước hội thoại khiến quy tắc tĩnh khó phát hiện; (2) **cân bằng giữa bảo mật và trải nghiệm vận hành** khi bổ sung nhiều lớp chứng thực (DPoP, mTLS, SLSA, HITL) làm tăng chi phí quản trị và có thể phát sinh thêm độ trễ mạng cho hệ thống công nghiệp dưới 1 giây; và (3) **phạm vi đánh giá mô hình** cần mở rộng trên nhiều dòng LLM thương mại và cấu trúc đa máy chủ hơn.

Các hướng nghiên cứu tiếp theo gồm: (1) kết hợp **AI vào chính lớp phòng thủ** (bộ phân loại ngữ nghĩa AI/ML và chính sách thích nghi theo ngữ cảnh để phát hiện *Toxic Agent Flows* đa lượt); (2) ứng dụng **Điện toán Bảo mật (Confidential Computing)** (`Intel SGX`, `AMD SEV`) bảo vệ ngữ cảnh MCP khi hệ điều hành máy chủ bị xâm nhập; (3) chuẩn hóa trường **chứng thực công cụ mật mã và lược đồ nhật ký SIEM** trong đặc tả MCP; (4) nghiên cứu bảo mật liên giao thức giữa tác tử với tác tử (A2A); và (5) xây dựng bộ thước đo định lượng cho các lớp phòng thủ MCP [15].

---

## VI. Kết luận và Khuyến nghị Triển khai

### A. Kết luận
Sự phổ biến của Giao thức Ngữ cảnh Mô hình (MCP) thúc đẩy ứng dụng AI tác tử trong doanh nghiệp nhưng làm mất hiệu lực các giả định cốt lõi của bảo mật API truyền thống trước bản chất xác suất của LLM và bề mặt tấn công ngôn ngữ tự nhiên. Từ các sự cố MCP năm 2025 đến những vụ tấn công chuỗi lạnh châu Âu cuối năm 2026, thực tế cho thấy lỗ hổng ở lớp công cụ AI có thể nhanh chóng dẫn tới lộ, lọt dữ liệu diện rộng hoặc thiệt hại vật lý.

Kế thừa khung nghiên cứu của Narajala và Habler (2025), tiểu luận chỉ ra năm khoảng trống thực tế và đề xuất kiến trúc **Cổng Trung gian Bảo mật Không Tin cậy 4 tầng** vận hành bằng mã nguồn tất định. Thực nghiệm độc lập trên Hệ thống Quản lý Tòa nhà (BMS) chạy LLM trực tiếp cho thấy sự kết hợp giữa quét CSP, ghim toàn vẹn SHA-256 chống *rug pull*, phân quyền JWT cùng phân tầng HITL/HOTL gắn tài nguyên, chốt chặn bất biến miền và lọc DLP nội tuyến ngăn chặn toàn bộ kịch bản tấn công (`0` bản ghi lộ, lọt, duy trì an toàn ngay cả khi lớp lọc tĩnh đầu tiên bị vượt mặt) với độ trễ dưới `1 ms` và đáp ứng khung pháp lý Việt Nam 2025-2026.

### B. Khuyến nghị Lộ trình Triển khai cho Doanh nghiệp Việt Nam
Thực tế triển khai AI tại các tổ chức cho thấy không nên đầu tư dàn trải hay thay thế ồ ạt hệ thống bảo mật cũ, mà cần đi theo nguyên tắc *từng bước, từ nhỏ đến lớn, kế thừa nền tảng hiện hữu và gom chung về một đầu mối SIEM/SOC* qua 3 giai đoạn:
1. **Giai đoạn 1 - Kiểm soát tức thời & Tuân thủ Pháp lý (0-3 tháng):** Kiểm kê toàn bộ máy chủ MCP và tiện ích AI đang kết nối dữ liệu nội bộ; đặt cổng trung gian nội tuyến áp dụng ghim SHA-256 chống *rug pull*, khóa quyền chỉ đọc mặc định và bật **lọc DLP che giấu PII trước khi gọi API LLM đặt ở nước ngoài** nhằm đáp ứng Luật 91/2025/QH15 và Nghị định 356/2025/NĐ-CP.
2. **Giai đoạn 2 - Chuẩn hóa trên Nền tảng Hiện hữu (3-6 tháng):** Đưa lưu lượng MCP qua API Gateway sẵn có (Mẫu 2), tích hợp IAM/AD nội bộ để chặn *Confused Deputy*, thiết lập chính sách **HITL/HOTL phân tầng rủi ro** theo từng nghiệp vụ và đẩy nhật ký JSONL bất biến về hệ thống SIEM/SOC tập trung đáp ứng Luật An ninh mạng 116/2025/QH15.
3. **Giai đoạn 3 - Tự động hóa & Zero-Trust Toàn diện (6-12+ tháng):** Chuyển các MCP Server trọng yếu sang hạ tầng container cô lập (Mẫu 3: Kubernetes + Service Mesh `mTLS`), nâng cấp xác thực lên DPoP/Vault, áp dụng chứng thực chuỗi cung ứng SLSA và kết hợp bộ phát hiện ngữ nghĩa dựa trên AI/ML.

---

## Tài liệu Tham khảo

[1] Anthropic, "Introducing the model context protocol (mcp)," Anthropic Developer Documentation, 2024. [Trực tuyến]. Địa chỉ: https://docs.anthropic.com/claude/protocols/mcp/overview  
[2] X. Hou, Y. Zhao, S. Wang, và H. Wang, "Model context protocol (mcp): Landscape, security threats, and future research directions," *arXiv preprint arXiv:2503.23278*, 2025.  
[3] D. Goodin, "Poisoned ai tools can leak secrets and execute malicious commands," *Ars Technica*, tháng 2/2024.  
[4] S. Rose, O. Borchert, S. Mitchell, và S. Connelly, "Zero trust architecture," National Institute of Standards and Technology (NIST), Special Publication 800-207, 2020.  
[5] J. Kindervag, "Build security into your network's dna: The zero trust network architecture," Forrester Research, 2010.  
[6] N. V. Sai và O. Narayan, "Securing agentic AI: A comprehensive threat model and mitigation framework for generative AI agents," *arXiv preprint arXiv:2504.19956*, 2025.  
[7] Cloud Security Alliance, "MAESTRO: A novel threat modeling framework for agentic ai," CSA Blog, tháng 2/2025.  
[8] K. Huang, A. Sheriff, J. Sotiropoulos, R. F. Del, và V. Lu, "Multi-agentic system threat modelling guide," OWASP GenAI Security Project, tháng 4/2025.  
[9] OWASP Foundation, "Announcing the owasp llm and gen ai security project initiative for securing agentic applications," 2024.  
[10] NIST, "AI 100-2 e2023 adversarial ml - a taxonomy of threats and mitigations," NIST Tech. Rep., 2023.  
[11] SSOJet, "Cloudflare supports remote hosting for anthropic's mcp servers," SSOJet Blog, tháng 4/2025.  
[12] E. G. Junior, S. Clinton, C. Hughes, V. Narajala, và T. Holmes, "LLM and GenAI data security best practices," 2025.  
[13] France 24, "Fresh wave of fridge cyberattacks hits European supermarkets," 02/11/2026. [Trực tuyến]. Địa chỉ: https://www.france24.com/en/europe/20261102-fresh-wave-of-fridge-cyberattacks-hits-european-supermarkets  
[14] Cybersecurity Dive, "French Blood Establishment (EFS) third-party refrigeration cyberattack near-miss," tháng 11/2026.  
[15] V. S. Narajala và I. Habler, "Enterprise-grade security for the model context protocol (mcp): Frameworks and mitigation strategies," *arXiv preprint arXiv:2504.08623v2*, tháng 5/2025.  
[16] Quốc hội nước CHXHCN Việt Nam, *Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15* (hiệu lực từ 01/01/2026, Khoản 1 Điều 20 về chuyển dữ liệu cá nhân xuyên biên giới) và Chính phủ, *Nghị định số 356/2025/NĐ-CP* (hiệu lực từ 01/01/2026, thay thế Nghị định số 13/2023/NĐ-CP).  
[17] Quốc hội nước CHXHCN Việt Nam, *Luật An ninh mạng số 116/2025/QH15* (thông qua ngày 10/12/2025, hiệu lực từ 01/07/2026, hợp nhất Luật số 86/2015/QH13 và Luật số 24/2018/QH14).  
[18] Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks, WhatsApp Exfiltration, and GitHub Toxic Agent Flows," Invariant Labs Security Research, 2025.  
