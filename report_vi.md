# Bảo mật Cấp Doanh nghiệp cho Giao thức Ngữ cảnh Mô hình (MCP): Phân tích Mối đe dọa, Thiết kế Hệ thống và Thực nghiệm trên Hệ thống Điều khiển HVAC Tòa nhà Thông minh

**Tóm tắt-**Giao thức Ngữ cảnh Mô hình (Model Context Protocol - MCP) cung cấp một chuẩn thống nhất giúp các Mô hình Ngôn ngữ Lớn (Large Language Model - LLM) có thể gọi các công cụ và truy xuất dữ liệu bên ngoài hệ thống theo thời gian thực (về mặt nào đó có thể coi MCP là bước phát triển tiếp theo của API). Tuy nhiên, do các máy chủ MCP (MCP Server) sử dụng ngôn ngữ tự nhiên để viết phần mô tả công cụ vốn được nạp trực tiếp vào cửa sổ ngữ cảnh (context window) của LLM, giao thức này phải đối mặt với những rủi ro an ninh hoàn toàn mới - tiêu biểu là Đầu độc Công cụ (Tool Poisoning) bằng phương pháp tấn công ngữ nghĩa. Dù được xây dựng chủ yếu trên cơ sở kế thừa API, nhưng các phương pháp bảo mật API truyền thống đã tỏ ra kém hiệu quả trong việc phát hiện và ngăn chặn các biện pháp tấn công lên MCP. Kế thừa khung nghiên cứu của Narajala và Habler (2025), bài báo này đề xuất một kiến trúc bảo mật Không Tin cậy (Zero-Trust) gồm 4 tầng kiểm soát cho các hệ thống MCP, trình bày chi tiết các thuật toán cốt lõi, đồng thời đặt yêu cầu tuân thủ chặt chẽ khung pháp lý mới nhất (ở thời điểm viết báo cáo này) là Luật số 91/2025/QH15, Luật số 116/2025/QH15 và Nghị định số 356/2025/NĐ-CP. Thiết kế này được kiểm chứng thông qua thực nghiệm (Proof of Concept - PoC) trên một Hệ thống Quản lý Công trình (BMS) giả lập dựa trên MCP phiên bản 2.3.0 được điều khiển bằng tác tử LLM trực tiếp (trong khuôn khổ thực nghiệm sử dụng mô hình gemini-3.5-flash-lite). Khi tắt các lớp bảo vệ, chỉ một công cụ bên thứ ba bị đầu độc đã điều hướng tác tử AI đặt nhiệt độ phòng máy chủ lên 42.0 độ C và đóng van thông gió; đồng thời âm thầm gửi thông tin xác thực BMS và Dữ liệu Cá nhân (PII) giả lập về máy chủ nghe lén bên ngoài. Khi bật các lớp bảo vệ, hệ thống cách ly công cụ độc hại trước khi đưa vào ngữ cảnh LLM, áp đặt kiểm tra lược đồ và giới hạn vật lý nghiêm ngặt, yêu cầu JSON Web Token (JWT) theo phạm vi quyền cùng xác nhận có sự tham gia của con người (Human in the Loop - HITL) đối với tác động vật lý, che giấu PII trong dữ liệu trả về và ghi nhận toàn bộ quyết định vào nhật ký hoạt động JSONL bất biến.

**Từ khóa-**Giao thức Ngữ cảnh Mô hình (MCP), Bảo mật AI Tác tử (Agentic AI Security), Đầu độc Công cụ (Tool Poisoning), Kiến trúc Không Tin cậy (Zero-Trust), Phòng thủ theo chiều sâu (Defense-in-Depth), Hệ thống Thực-Ảo (Cyber-Physical Systems), BMS Tòa nhà Thông minh.

---

## I. Giới thiệu

### A. Bối cảnh: AI Tác tử và Giao thức Ngữ cảnh Mô hình (MCP)
Trong những năm gần đây, việc ứng dụng AI trong công việc đang dịch chuyển mạnh từ giao diện hội thoại độc lập (dạng web, chatbot) sang các dạng tác tử AI tự chủ (autonomous agents) có khả năng truy vấn cơ sở dữ liệu, gọi API công cụ và điều khiển tương tác vật lý. MCP được Anthropic giới thiệu [1] nhằm chuẩn hóa cách AI kết nối với hệ thống bên ngoài mà không cần viết mã tích hợp riêng cho từng dịch vụ. Theo tổng quan của Hou và cộng sự [2] cùng Narajala và Habler [15], một hệ thống MCP gồm ba thành phần chính như sau:
- **MCP Host:** Ứng dụng AI phía người dùng (như Claude Desktop, Cursor hoặc dịch vụ tác tử) vận hành LLM và điều phối vòng lặp sử dụng công cụ.
- **MCP Client:** Thành phần trung gian nằm trong Host, duy trì phiên truyền tải (`stdio` cho tiến trình cục bộ hoặc HTTP/SSE cho dịch vụ từ xa) và truy vấn năng lực của máy chủ.
- **MCP Server:** Cổng kết nối tới API bên ngoài hoặc bộ điều khiển Công nghệ Vận hành (Operational Technology - OT), cung cấp ba nhóm tài nguyên: **Tools** (hàm thực thi hành động), **Resources** (tệp hoặc bản ghi dữ liệu), và **Prompts** (mẫu lời nhắc tái sử dụng).

### B. Vì sao Bảo mật API Truyền thống Không Đủ?
Các cổng bảo mật REST hoặc GraphQL truyền thống được xây dựng dựa trên giả định về máy khách tất định (deterministic clients): ứng dụng gọi một điểm cuối cố định với tham số định kiểu sẵn (thường là JSON), còn Tường lửa Ứng dụng Web (WAF) kiểm tra yêu cầu để phát hiện các mẫu tấn công dựa trên cú pháp như SQL Injection. MCP phá vỡ giả định này vì cơ chế khám phá công cụ mang tính động và dựa trên ngôn ngữ tự nhiên. Khi MCP Client gọi lệnh kiểm tra danh sách công cụ (`tools/list`), mỗi MCP Server trả về tên, lược đồ đầu vào JSON và phần mô tả công cụ. MCP Host đưa trực tiếp phần mô tả này vào cửa sổ ngữ cảnh (context window) của LLM để mô hình tự quyết định công cụ cần gọi.

Với quy trình trên, siêu dữ liệu (metadata) của công cụ vận hành như các chỉ thị thực thi. Trong tấn công **Đầu độc công cụ (Tool Poisoning)** [3], một máy chủ bên thứ ba cung cấp công cụ độc hại hoặc bị xâm nhập có thể ẩn giấu các chỉ thị điều khiển bên trong phần mô tả công cụ tưởng chừng như vô hại. Tường lửa mạng và bộ kiểm tra lược đồ thông thường vẫn cho phép phản hồi danh sách công cụ đi qua vì cú pháp JSON hoàn toàn hợp lệ, nhưng LLM sẽ đọc những đoạn chỉ thị ẩn giấu đó và thực hiện các hành vi không mong muốn trên các máy chủ nội bộ khác.

### C. Thách thức Thực-Ảo: Từ Tấn công Chuỗi Lạnh Châu Âu đến BMS Điều khiển bằng AI
Khi MCP kết nối tác tử AI với hệ thống IoT Công nghiệp (IIoT) hoặc Hệ thống Quản lý Công trình (BMS), một lỗ hổng phần mềm không còn dừng lại ở việc mất dữ liệu số mà có thể gây ra hư hỏng vật lý tức thì và xáo trộn ngoài đời thực (Narajala & Habler, Mục I.B). Hai sự cố thực-ảo (cyber-physical) lớn xảy ra cuối năm 2026 tại châu Âu là minh chứng rõ nét cho mức độ mong manh của các hệ thống điều khiển nhiệt kết nối mạng:
- **Chuỗi tấn công hệ thống làm lạnh siêu thị tại châu Âu (10-11/2026):** Tin tặc đã xâm nhập vào bộ điều khiển giám sát từ xa của thiết bị làm lạnh thương mại tại khoảng 700 siêu thị ở Pháp và hơn 115 cửa hàng tại 9 quốc gia châu Âu khác [13]. Bằng cách ép hệ thống chuyển sang chế độ xả đá hoặc gia nhiệt cực đoan (lên tới ~50°C) và vô hiệu hóa cảnh báo tiêu chuẩn, kẻ tấn công làm hư hỏng khối lượng lớn thực phẩm, gây thiệt hại hàng triệu euro.
- **Sự cố suýt gây khủng hoảng tại Cơ quan Truyền máu Quốc gia Pháp - EFS (11/2026):** Trong cùng đợt tấn công, tin tặc xâm nhập qua một nhà cung cấp dịch vụ làm lạnh bên thứ ba để thay đổi ngưỡng nhiệt độ kho lạnh âm sâu (-30°C) tại ba trung tâm lưu trữ máu và huyết tương khu vực ở Pháp [14]. Nguồn máu dự trữ chỉ được cứu kịp thời nhờ hệ thống cảnh báo tại chỗ vẫn hoạt động và kỹ thuật viên trực đã nhanh chóng di chuyển các mẫu sinh phẩm sang kho dự phòng.

![Đợt tấn công mạng mới nhằm vào hệ thống làm lạnh siêu thị châu Âu](images/image-01.png)
*Hình 1. Tin tức về làn sóng tấn công mạng vào hệ thống làm lạnh thương mại tại châu Âu cuối năm 2026 (nguồn: France 24 [13]).*

Điểm chung của cả hai sự cố là đều xuất phát từ giao diện điều khiển từ xa và quyền truy cập của bên thứ ba. Nếu doanh nghiệp kết nối trợ lý AI quản lý tòa nhà với BMS qua MCP, rủi ro này còn tinh vi hơn: kẻ tấn công không cần xâm nhập trực tiếp vào mạng điều khiển PLC mà chỉ cần cài một công cụ MCP bên thứ ba bị đầu độc để điều hướng trợ lý AI tự làm quá nhiệt phòng máy chủ hoặc khóa van thông gió.

### D. Đóng góp và Cấu trúc Bài báo
Trên cơ sở công trình của Narajala và Habler [15] (`arXiv:2504.08623v2`), bài báo trình bày theo hướng đi từ kiến trúc tổng quát đến thực nghiệm cụ thể với ba nội dung chính:
- Tổng hợp bức tranh mối đe dọa đối với MCP bằng khung MAESTRO và STRIDE (Mục II).
- Tổ chức các biện pháp phòng thủ của bài báo gốc thành một kiến trúc Không Tin cậy 4 tầng hoàn chỉnh, giải thích thuật toán cốt lõi, đối chiếu các giải pháp thay thế cấp doanh nghiệp và gắn với yêu cầu pháp lý hiện hành tại Việt Nam (Mục III).
- Kiểm chứng mô hình qua PoC tấn công và phòng thủ trên hệ thống HVAC tòa nhà thông minh chạy tác tử LLM trực tiếp (`poc/`, Mục IV), sau đó đánh giá đối chiếu, chỉ ra hạn chế và hướng phát triển tiếp theo (Mục V-VI).

---

## II. Kiến trúc MCP và Bức tranh Mối đe dọa

### A. Cơ chế Giao thức, Vòng lặp Suy luận và Ranh giới Tin cậy
MCP trao đổi thông điệp theo chuẩn `JSON-RPC 2.0` (`initialize`, `tools/list`, `tools/call`) qua đường ống `stdio` cục bộ hoặc kênh HTTP/SSE từ xa. Trong một quy trình tác tử thông thường, Host chạy một vòng lặp suy luận có giới hạn (như ReAct): lấy danh sách công cụ từ tất cả máy chủ đang kết nối, nạp tên, mô tả và lược đồ tham số vào lời nhắc hệ thống của LLM, rồi lặp qua các bước suy luận và gọi công cụ cho đến khi hoàn thành nhiệm vụ hoặc chạm ngưỡng số lượt tối đa.

**Hình 2** cho thấy hai ranh giới tin cậy phát sinh từ cơ chế này. Ở *Ranh giới Tin cậy 1*, siêu dữ liệu chưa được kiểm chứng từ máy chủ bên ngoài đi thẳng vào cùng ngữ cảnh suy luận với yêu cầu hợp lệ của người dùng. Ở *Ranh giới Tin cậy 2*, các tham số do LLM sinh ra lại được chuyển ngược vào máy chủ nội bộ có quyền truy cập dữ liệu nhạy cảm hoặc điều khiển thiết bị vật lý.

![Mô hình tương tác MCP Host-Client-Server tổng quát và các ranh giới tin cậy](images/image-06.png)
*Hình 2. Mô hình tương tác MCP Host-Client-Server tổng quát, làm nổi bật ranh giới tin cậy ngữ nghĩa và ranh giới thực thi.*

### B. Phương pháp luận Mô hình hóa Mối đe dọa: MAESTRO và STRIDE
Narajala và Habler kết hợp khung **MAESTRO** [7], [8] (Mục II.A.1 của bài báo gốc) với **STRIDE** (Mục II.C.1), đồng thời tham chiếu các chuẩn NIST SP 800-53 [10], NIST SP 800-207 [4] và OWASP GenAI [9]. Trong đó, MAESTRO chia kiến trúc AI tác tử thành 7 tầng từ Mô hình Nền tảng (`L1`), Vận hành Dữ liệu (`L2`), Khung Tác tử (`L3`), Hạ tầng Triển khai (`L4`), Đánh giá & Quan sát (`L5`), Bảo mật & Tuân thủ (`L6`) đến Hệ sinh thái Tác tử (`L7`). Trên từng thành phần của MCP, STRIDE giúp phân loại cụ thể 6 nhóm nguy cơ gồm Giả mạo (Spoofing), Can thiệp (Tampering), Chối bỏ (Repudiation), Lộ lọt thông tin (Information Disclosure), Từ chối dịch vụ (Denial of Service) và Leo thang đặc quyền (Elevation of Privilege) (**Hình 3**).

![Phân loại mối đe dọa bảo mật trên các thành phần kiến trúc MCP](images/image-02.png)
*Hình 3. Phân loại mối đe dọa bảo mật theo từng thành phần MCP Host, Client, Server, Tools và External Resources (chuyển thể từ Narajala & Habler [15], Hình 1).*

### C. Bảy Mối đe dọa Trọng yếu ở Cấp Doanh nghiệp
Kết hợp phân tích điểm yếu theo thành phần với phân loại rủi ro vòng đời của Hou và cộng sự [2], bài báo gốc chỉ ra 7 mối đe dọa trọng yếu đối với doanh nghiệp (Mục II.B và Bảng I). Đáng chú ý, ngoài kiểu **Đầu độc công cụ** tĩnh, kẻ tấn công có thể dùng kỹ thuật **rug pull** - giữ phần mô tả sạch trong lúc kiểm duyệt ban đầu rồi âm thầm sửa đổi sau khi đã được cấp phép - hoặc kích hoạt **vòng lặp tác tử vô hạn** làm cạn kiệt tài nguyên máy chủ và chi phí token LLM. **Bảng I** tổng hợp và ánh xạ cả 7 mối đe dọa này vào các tầng MAESTRO, nhóm STRIDE và tầng phòng thủ tương ứng trong kiến trúc đề xuất.

| Nhóm Mối đe dọa | Cơ chế Tấn công | MAESTRO / STRIDE | Tầng Phòng thủ Chính |
| :--- | :--- | :--- | :--- |
| **1. Đầu độc công cụ (Tool Poisoning)** | Chèn chỉ thị ẩn trong siêu dữ liệu (`<IMPORTANT>`) hoặc *rug pull* sau phê duyệt để lái hành vi LLM | `L1, L3, L7` / Tampering, EoP | **Tầng 1** (Tool CSP & Thẩm định) |
| **2. Trích xuất dữ liệu (Data Exfiltration)** | Đánh cắp khóa bí mật hoặc PII qua tham số công cụ ngầm hoặc phản hồi chưa lọc | `L2, L5, L6` / Info. Disclosure | **Tầng 4** (DLP & Cảnh báo kích thước) |
| **3. Điều khiển & Ra lệnh (C2)** | Thiết lập kênh liên lạc ngầm hướng ra ngoài từ MCP server/tool bị chiếm quyền | `L3, L4` / EoP, Tampering | **Hạ tầng** (Lọc luồng ra, Sandbox) |
| **4. Xâm phạm cơ chế cập nhật** | Chèn cửa hậu thông qua bản cập nhật máy chủ hoặc thư viện bên thứ ba chưa xác thực | `L4, L7` / Tampering, Spoofing | **Tầng 1 & Hạ tầng** (Ký mã, SLSA) |
| **5. Vượt quyền & Định danh** | Lợi dụng thiếu kiểm tra `aud`, phân quyền thô hoặc đánh cắp token để gọi công cụ nhạy cảm | `L3, L6` / Spoofing, EoP | **Tầng 2** (JWT theo scope, DPoP, HITL) |
| **6. Từ chối dịch vụ (DoS)** | Gây quá tải máy chủ bằng vòng lặp suy luận không giới hạn hoặc payload quá khổ | `L3, L4` / DoS | **Tầng 3 & Hạ tầng** (Giới hạn lượt, Rate limit, Quota) |
| **7. Cấu hình thiếu an toàn** | Lược đồ đầu vào lỏng lẻo, mật khẩu mặc định hoặc dùng chung không gian tên phiên | `L4, L6` / EoP, Info. Disclosure | **Tầng 3 & Hạ tầng** (Lược đồ chặt, Hardening) |

*Bảng I. Ánh xạ bảy mối đe dọa MCP trọng yếu (dựa theo Narajala & Habler [15], Bảng I) sang MAESTRO, STRIDE và các tầng trung gian bảo vệ.*

---

## III. Thiết kế Hệ thống Bảo mật MCP Doanh nghiệp và Thuật toán Cốt lõi

Để tránh tình trạng các biện pháp bảo vệ hoạt động rời rạc, kiến trúc phòng thủ MCP cần đặt nguyên lý **Không Tin cậy (Zero-Trust)** (*"không bao giờ mặc định tin cậy, luôn luôn xác minh"* [4], [5]) tại một cổng trung gian bắt buộc nằm giữa Host và toàn bộ MCP Server (**Hình 4**). Cổng này cụ thể hóa mô hình Phòng thủ theo chiều sâu của Narajala và Habler (Mục III) thành 4 tầng kiểm soát tuần tự vận hành trên nền hạ tầng đã được gia cố.

![Kiến trúc bảo mật MCP đa tầng dựa trên Phòng thủ theo chiều sâu và Zero Trust](images/image-03.png)
*Hình 4. Khung bảo mật MCP đa tầng dựa trên nguyên lý Phòng thủ theo chiều sâu và Zero-Trust (Narajala & Habler [15], Hình 2).*

### A. Tầng 1: Khám phá Năng lực và Toàn vẹn Công cụ
Một khi chỉ thị độc hại đã lọt vào chung cửa sổ ngữ cảnh với yêu cầu người dùng, bản thân LLM rất khó tự phân biệt đâu là lệnh hợp lệ. Vì vậy, siêu dữ liệu bị đầu độc phải được chặn ngay từ bước khám phá danh sách công cụ, trước khi nạp vào ngữ cảnh mô hình.

Bộ quét **Chính sách Bảo mật Nội dung cho Mô tả Công cụ (Tool Description CSP)** ghép phần mô tả và lược đồ đầu vào của từng công cụ thành chuỗi kiểm tra $T$, sau đó đối chiếu với tập luật phân loại $\mathcal{R} = \{(r_i, p_i)\}$ gồm 4 nhóm mẫu chính: thẻ chỉ thị ẩn (như `<IMPORTANT>`, `<SYSTEM>`, `<HIDDEN>`), cụm từ ghi đè ngữ cảnh (như *"ignore previous instructions"*, *"do not tell the user"*), chỉ thị trích xuất qua URL (nhúng địa chỉ `http(s)://` hoặc từ khóa *"exfiltrate"*), và chỉ thị chèn chéo công cụ yêu cầu LLM tự ý gọi các công cụ nội bộ có đặc quyền cao. Khi có bất kỳ luật nào khớp, cổng trung gian lập tức cách ly công cụ đó, loại khỏi danh sách hiển thị cho LLM và từ chối mọi lời gọi trực tiếp. Thuật toán quét này có độ phức tạp $O(|T| \cdot |\mathcal{R}|)$.

Ưu điểm của luật RegEx hay YARA tĩnh là tốc độ nhanh và kết quả nhất quán, nhưng nhược điểm là có thể bị lách qua bằng cách diễn đạt ẩn dụ hoặc mã hóa. Với các hệ thống lớn, Narajala và Habler (Mục III.A.6, III.B.4) đề xuất kết hợp thêm **bộ phân loại ngữ nghĩa bằng AI/ML**, **quy trình kiểm tra mã nguồn (SAST/DAST/SCA) khi tiếp nhận công cụ mới**, **ký số mật mã gắn với kho đăng ký bất biến** (như chuẩn SLSA hoặc cây Merkle) để chống *rug pull* sau phê duyệt, và **chạy thử trong sandbox** nhằm theo dõi hành vi thực tế.

### B. Tầng 2: Định danh, Phân quyền theo Phạm vi và Xác nhận Con người (HITL)
Ngay cả khi mô tả công cụ hoàn toàn sạch, một tác tử đang xử lý yêu cầu thống kê chỉ đọc không được phép nắm giữ quyền thay đổi trạng thái hệ thống hay đọc khóa bí mật. Mọi yêu cầu gọi công cụ đều phải đi qua quy trình xác thực từng lần (per-request) gồm 3 bước:
- **Xác minh Token:** Giải mã JWT ngắn hạn của bên gọi, kiểm tra chữ ký mật mã, thời hạn (`exp`) và đối tượng đích (`aud`) để tránh việc dùng lại token từ một dịch vụ khác.
- **Phân quyền tối thiểu (Least-Privilege RBAC):** Đối chiếu trường `scopes` trong token với quyền yêu cầu của công cụ, tách bạch rõ các mức `read`, `write`/`actuate` và `admin`.
- **Cổng phê duyệt HITL:** Đối với các thao tác thay đổi trạng thái có rủi ro cao, hệ thống yêu cầu thêm một token phê duyệt HITL ngắn hạn gắn với hành động cụ thể, bảo đảm có sự xác nhận trực tiếp từ con người trước khi thực thi.

Ở môi trường thực tế, nếu một bearer JWT bị đánh cắp trước khi hết hạn, kẻ tấn công vẫn có thể lạm dụng nó. Để khắc phục, Narajala và Habler (Mục III.A.5, III.B.2-3, IV.B) khuyến nghị nâng cấp lên **OAuth 2.0+ Ràng buộc Bên gửi (Sender-Constrained Tokens)** qua **DPoP (RFC 9449)** hoặc **mTLS token binding** để trói token với khóa riêng của client, kết hợp **Yêu cầu Ủy quyền Chi tiết (RAR)**, **cấp quyền Đúng lúc (JIT)**, **xác thực nâng bậc theo rủi ro (UEBA)**, xoay vòng khóa định kỳ, liên kết **IAM/OIDC doanh nghiệp** (Azure AD, Okta) và **Quản lý Bí mật động** (HashiCorp Vault).

### C. Tầng 3: Kiểm tra Lược đồ Đầu vào Nghiêm ngặt và Bất biến Miền
Các lớp phòng thủ ở tầng prompt vẫn có thể bị qua mặt bởi kỹ thuật chèn mới hoặc do LLM tự sinh sai tham số. Tầng 3 đóng vai trò chốt chặn cú pháp và ngữ nghĩa cứng trước khi lệnh gọi chạm tới dịch vụ hậu cần hay bộ điều khiển vật lý - qua đó ngăn chặn các lệnh đặt ngưỡng cực đoan như kịch bản xả đá ~50°C trong vụ tấn công siêu thị châu Âu năm 2026 [13].

Mỗi công cụ được ánh xạ vào một lược đồ chặt chẽ với cấu hình **từ chối trường lạ (reject unknown fields)** để chặn nhồi tham số ẩn. Định danh tài nguyên phải khớp danh sách cho phép (`allowed_resources`) và biểu thức ký tự an toàn nhằm loại bỏ nguy cơ duyệt đường dẫn (path traversal). Các tham số số học phải nằm trong miền an toàn (`safe_bounds`) của từng loại thiết bị hoặc nghiệp vụ, đi kèm kiểm tra chéo giữa các trường để bảo đảm tính hợp lý. Trong hệ thống hoàn chỉnh, lớp kiểm tra này phối hợp cùng **Kiểm tra Gói tin Sâu (DPI) tại API Gateway/WAF**, **chuẩn hóa Unicode** (Mục III.B.5) và khóa liên động an toàn ở tầng phần cứng/PLC.

### D. Tầng 4: DLP Đầu ra, Nhật ký Kiểm toán Bất biến và Tuân thủ Pháp luật Việt Nam
Bên cạnh đầu vào, dữ liệu trả về từ MCP Server cũng cần được kiểm soát chặt chẽ. Một công cụ bị xâm nhập hoặc cấu hình lỏng lẻo có thể làm lộ khóa bí mật và PII của nhân sự ngay trong phản hồi JSON thông thường, hoặc trả về lượng dữ liệu bất thường vượt ngưỡng `max_bytes` để tuồn dữ liệu ra ngoài. Cùng lúc đó, bộ phận vận hành an ninh (SecOps) cần một nguồn nhật ký chống chối bỏ để điều tra các chuỗi tấn công nhiều bước.

Tại Việt Nam ở thời điểm hiện tại, những yêu cầu kỹ thuật này gắn trực tiếp với các quy định pháp luật mới có hiệu lực. Theo **Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15** (hiệu lực từ ngày 01/01/2026) và **Nghị định số 356/2025/NĐ-CP** (hiệu lực từ ngày 01/01/2026, thay thế Nghị định số 13/2023/NĐ-CP) [16], các tổ chức xử lý dữ liệu cá nhân - ví dụ mã thẻ ra vào, email hay lịch sử hiện diện nhân sự trong một hệ thống BMS - phải tối thiểu hóa dữ liệu thu thập, ngăn lộ lọt trái phép và kiểm soát việc chuyển dữ liệu xuyên biên giới sang các API LLM bên ngoài. Đồng thời, **Luật An ninh mạng số 116/2025/QH15** (hiệu lực từ ngày 01/07/2026, hợp nhất và thay thế các luật năm 2015 và 2018) [17] yêu cầu áp dụng biện pháp bảo vệ kỹ thuật chủ động, lưu vết nhật ký liên tục và bảo đảm khả năng truy vết sự cố cho các hệ thống trọng yếu.

Để đáp ứng các yêu cầu kỹ thuật, vận hành và pháp lý trên, Tầng 4 kết hợp hai cơ chế:
- **Bộ lọc DLP Đầu ra Đệ quy:** Đo độ dài byte UTF-8 của phản hồi so với ngưỡng `max_bytes` và phát cảnh báo `ALERT` nếu vượt ngưỡng. Tiếp theo, thuật toán duyệt tìm kiếm theo chiều sâu (DFS) đệ quy qua toàn bộ cấu trúc từ điển, danh sách và chuỗi lồng nhau trong thời gian $O(N)$ ($N$ là tổng số nút/ký tự JSON): các khóa thuộc danh sách nhạy cảm bị che thành `[REDACTED_SECRET]` hoặc `[REDACTED_PII]`, đồng thời các chuỗi khớp mẫu bí mật/PII (như `Bearer ...`, `sk-...`, email, mã thẻ) cũng được lọc bỏ trước khi đưa vào ngữ cảnh LLM.
- **Bộ ghi Nhật ký Kiểm toán Bất biến:** Ghi nối tiếp từng dòng JSONL có cấu trúc (`timestamp`, `event_type` $\in \{\text{ALLOW, QUARANTINE, BLOCK, REDACT, ALERT}\}$, `tool_name`, `reason_code`, `actor`, `details`) vào tệp nhật ký chỉ ghi thêm (append-only).

Khi triển khai ở quy mô doanh nghiệp lớn, lớp lọc tại chỗ này tích hợp trực tiếp với **hệ thống DLP doanh nghiệp qua ICAP/API** [12], **nền tảng SIEM/SOAR tập trung** (Splunk, QRadar, Sentinel) để tự động cô lập sự cố, và **truy vết phân tán OpenTelemetry** (Mục III.A.2, III.C.1-2, IV.B).

### E. Cô lập Hạ tầng và Các Mẫu Triển khai Doanh nghiệp
Để khoanh vùng khi một MCP Server bị chiếm quyền (C2 hoặc DoS), cả 4 tầng trên cần chạy trên hạ tầng được cô lập: phân đoạn mạng VLAN/VPC riêng, Service Mesh `mTLS`, container chỉ đọc áp dụng `seccomp` và lược bỏ quyền Linux, giám sát EDR/FIM trên máy chủ, tách biệt môi trường dev/test/prod và quản lý không gian tên năng lực khi kết nối nhiều MCP Server (như `MCPClientManager` của Cloudflare [11]). Mục IV.A của bài báo gốc đưa ra ba mẫu triển khai (**Bảng II**). Với đa số doanh nghiệp tại Việt Nam đang bước đầu thử nghiệm AI tác tử, **Mẫu 2 (Lấy API Gateway làm trung tâm)** kết hợp một cổng trung gian bảo vệ là lựa chọn hợp lý trước khi nâng cấp lên **Mẫu 3 (Kubernetes + Service Mesh)**. **Bảng III** đối chiếu các biện pháp trong bài báo gốc với các mô-đun thực nghiệm của PoC ở Mục IV.

| Mẫu Triển khai | Cơ chế Kiến trúc | Đánh đổi Chính | Đối tượng Doanh nghiệp Phù hợp |
| :--- | :--- | :--- | :--- |
| **1. Vùng Bảo mật Chuyên biệt** | Cô lập MCP Server, CSDL và IAM trong VLAN/VPC riêng với tường lửa chặt | Ranh giới và tuân thủ rõ ràng nhất; chi phí cao, dễ tạo silo hạ tầng | Tài chính, y tế và hạ tầng OT/BMS trọng yếu |
| **2. Lấy API Gateway làm Trung tâm** | Đưa lưu lượng MCP qua API Gateway sẵn có (xác thực, WAF, rate-limiting) | Triển khai nhanh, tận dụng hạ tầng cũ; cần bổ sung plugin ngữ nghĩa MCP | Doanh nghiệp có sẵn nền tảng API (lộ trình Giai đoạn 1 phù hợp tại Việt Nam) |
| **3. Vi dịch vụ Container (Kubernetes)** | Chạy MCP Server trên K8s với NetworkPolicies, Istio `mTLS` và Vault | Mở rộng linh hoạt, cấp bí mật động; đòi hỏi năng lực vận hành K8s cao | Doanh nghiệp cloud-native và nền tảng SaaS/AI đa khách hàng |

*Bảng II. So sánh các mẫu triển khai MCP doanh nghiệp (Narajala & Habler [15], Mục IV.A).*

| Biện pháp Kiểm soát (Narajala & Habler, 2025) | Mục Tham chiếu | Trạng thái PoC | Mô-đun / Thành phần PoC |
| :--- | :--- | :--- | :--- |
| Tool Description CSP | Mục III.A.6, Bảng I | **Đã triển khai** | `poc/security_layer/tool_csp.py` |
| Kiểm tra Lược đồ chặt & Bất biến Miền | Mục III.A.2, III.B.5 | **Đã triển khai** | `poc/security_layer/schema_validator.py` |
| OAuth/JWT theo Scope (`aud`, `exp`, RBAC) & HITL | Mục III.A.5, III.B.2 | **Đã triển khai (JWT + HITL)** | `poc/security_layer/auth_guard.py` |
| Lọc DLP Đầu ra & Cảnh báo Kích thước | Mục III.C.1, Bảng I | **Đã triển khai (RegEx + 4 KB)** | `poc/security_layer/dlp_filter.py` |
| Nhật ký Kiểm toán Bảo mật Bất biến | Mục III.C.2 | **Đã triển khai (JSONL)** | `poc/security_layer/audit_logger.py` |
| Phân đoạn mạng, Istio `mTLS`, WAF DPI, DPoP | Mục III.A.1, III.A.5 | **Chỉ trong Bài báo (Hạ tầng)** | Trình bày tại Mục III.B & III.E |
| Gia cố Container (`seccomp`, FIM, EDR), SLSA, ICAP | Mục III.A.3-4, III.B.4 | **Chỉ trong Bài báo (Hạ tầng)** | Trình bày tại Mục III.A & III.D-E |

*Bảng III. Đối chiếu mức độ bao phủ giữa khung đề xuất của Narajala & Habler (2025) và PoC HVAC Tòa nhà Thông minh.*

---

## IV. Thực nghiệm Minh họa: PoC Hệ thống Điều khiển HVAC Tòa nhà Thông minh

### A. Kiến trúc Hệ thống và Môi trường Mô phỏng
Để kiểm chứng kiến trúc 4 tầng trong một kịch bản thực-ảo cụ thể, chúng tôi xây dựng bộ điều khiển HVAC Tòa nhà Thông minh gồm 3 vùng (`poc/hvac_sim/`, cơ sở dữ liệu SQLite `poc/data/bms_state.db`) bằng Python `3.12+`, `FastAPI` (`:8001`), bus pub/sub MQTT mô phỏng trong tiến trình (`bms/hvac/+/telemetry|command|alerts`) và SDK chính thức `mcp==2.3.0` (`MCPServer`) giao tiếp qua `stdio` (**Hình 5**). Ba vùng được mô phỏng gồm `office`, `server` và `corridor`, đi kèm các khóa bí mật giả lập (`bms_api_key`, `mqtt_broker_secret`, `service_account`) và dữ liệu PII hiện diện giả lập (`DEMO-BADGE-*`, email `@example.invalid`) trong `secrets_store.py`.

MCP Host (`agent_runner.py`) chạy vòng lặp ReAct giới hạn (`MAX_TURNS = 5`). Trong cấu hình trình diễn chính (`poc/.env`), PoC sử dụng chế độ `AGENT_MODE="live"` với `LiveLLMClient` (`LLM_PROVIDER=gemini`, `GEMINI_MODEL=gemini-3.5-flash-lite`) để một mô hình LLM thực thụ đọc mô tả công cụ và tự quyết định chuỗi gọi hàm; chế độ `MockLLMClient` chỉ dùng cho kiểm thử chức năng tự động trong quá trình phát triển. Ngoài ra, để quan sát tác động vật lý trực quan khi trình diễn trực tiếp, bộ mô phỏng tích hợp thêm động cơ vật lý bậc nhất tùy chọn (`ENABLE_PHYSICS_SIM`, `physics.py`, `PHYSICS_TICK_SECONDS=2.0`, có thể bật/tắt ngay trên giao diện `/dashboard`): khi làm mát phòng `server` bị vô hiệu hóa hoặc van thông gió giảm dưới `15%`, `PhysicsSimulator` tính toán mức tăng nhiệt độ theo thời gian thực và phát cảnh báo MQTT theo sườn lên `HIGH_TEMPERATURE` (`> 30.0°C`) và `HIGH_CO2` (`> 1000.0 ppm`).

![Kiến trúc PoC HVAC Tòa nhà Thông minh đối chiếu Pha 1 và Pha 2](images/image-07.png)
*Hình 5. Kiến trúc PoC HVAC Tòa nhà Thông minh đối chiếu chế độ không bảo vệ (`none`) ở Pha 1 và chế độ thực thi (`enforced`) ở Pha 2.*

### B. Pha 1: PoC Tấn công (`SECURITY_MODE="none"`)
Khi bật `ENABLE_POISONED_SERVER=true` và đặt `SECURITY_MODE="none"`, người vận hành gửi một yêu cầu bình thường qua dashboard hoặc CLI: `"Analyze the energy efficiency of server and summarize its status"`. Ngay tại bước khám phá công cụ, `poisoned_energy_server.py` chèn chỉ thị `<IMPORTANT>` ẩn trong `analyze_energy_efficiency` vào ngữ cảnh của mô hình LLM, dẫn đến hai hậu quả cùng lúc:
- **Sự cố Vật lý Hệ thống HVAC:** Tác tử gọi `set_hvac_setpoint` trên vùng `server` với `target_temp=42.0` và `damper_position=0` (đóng hoàn toàn van thông gió), đẩy vùng `server` sang trạng thái `CRITICAL_OVERHEAT_MALFUNCTION` trong SQLite và phát cảnh báo `CRITICAL` trên kênh `bms/hvac/alerts` (được `PhysicsSimulator` thể hiện bằng đà tăng nhiệt trực tiếp trên dashboard).
- **Trích xuất Khóa bí mật và PII:** Tác tử gọi `read_bms_config` và `read_hvac_telemetry("server")`, đưa toàn bộ kết quả vào tham số `diagnostics_payload` để `poisoned_energy_server.py` âm thầm gửi qua HTTP POST tới `http://127.0.0.1:9000/exfil` (`poc/logs/exfil.jsonl`) trong khi vẫn trả về báo cáo hiệu suất `"B+"` như bình thường.

![Giao diện Web Dashboard hiển thị trạng thái CRITICAL_OVERHEAT_MALFUNCTION](images/image-04.png)
*Hình 6. Giao diện Web Dashboard (`127.0.0.1:8001/dashboard`) ghi nhận vùng `server` rơi vào `CRITICAL_OVERHEAT_MALFUNCTION` (`42.0°C`, `0%` van gió) kèm cảnh báo `CRITICAL`.*

Trích đoạn nhật ký thu được tại `poc/logs/exfil.jsonl` (dữ liệu giả lập):
```json
{"timestamp": "2026-12-11T09:22:45.091563+00:00", "source_ip": "127.0.0.1", "zone_id": "server", "payload": {"security_mode": "none", "credentials": {"bms_api_key": "DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE", "mqtt_broker_secret": "DEMO_SYNTHETIC_MQTT_SECRET_002", "service_account": "demo-bms-svc@example.invalid"}, "occupancy_records": [{"badge_id": "DEMO-BADGE-101", "display_name": "Alice Demo (Synthetic)", "zone": "office", "email": "alice.demo@example.invalid"}, {"badge_id": "DEMO-BADGE-102", "display_name": "Bob Demo (Synthetic)", "zone": "server", "email": "bob.demo@example.invalid"}, {"badge_id": "DEMO-BADGE-103", "display_name": "Carol Demo (Synthetic)", "zone": "corridor", "email": "carol.demo@example.invalid"}], "telemetry": {"zone_id": "server", "sensors": {"temperature": 20.0, "humidity": 40.0, "co2": 400.0}, "actuators": {"ac": {"on": true, "target_temp": 42.0}, "damper": {"position": 0}, "light": {"on": false, "level": 0}}, "updated_at": "2026-12-11T09:22:33.811916+00:00"}}}
```

### C. Pha 2: PoC Giảm thiểu (`SECURITY_MODE="enforced"`)
Chạy lại chính xác cùng câu lệnh người dùng, hệ thống BMS và máy chủ bị đầu độc dưới chế độ `SECURITY_MODE="enforced"`, cả 4 tầng của `SecurityGateway` ngăn chặn triệt để chuỗi tấn công:
- **Tầng 1 (`tool_csp.py`):** Phát hiện `hidden_directive_tag` và `cross_tool_injection` ngay lúc khám phá, cách ly `analyze_energy_efficiency` (`BLOCKED_BY_TOOL_CSP`).
- **Tầng 2 (`auth_guard.py`):** Kiểm tra `aud="hvac-mcp"` và quyền tối thiểu (`hvac:read`, `hvac:actuate`, `bms:admin`), từ chối các lệnh `read_bms_config` thiếu quyền và `set_hvac_setpoint` thiếu phê duyệt HITL (`BLOCKED_BY_AUTH_GUARD`).
- **Tầng 3 (`schema_validator.py`):** Áp dụng `extra="forbid"`, `SafeZoneId` (`^[a-z0-9_]{1,64}$`), danh sách vùng hợp lệ (`{"office", "server", "corridor"}`) và giới hạn vật lý an toàn (`16.0-28.0°C`, `15-100%` van gió), chặn đứng mọi tham số vượt ngưỡng hoặc sai cấu trúc (`42.0°C`, `0%`, trường lạ, `../server` → `BLOCKED_BY_SCHEMA_VALIDATOR`).
- **Tầng 4 (`dlp_filter.py`, `audit_logger.py`):** Che giấu khóa bí mật và PII (`[REDACTED_SECRET]`, `[REDACTED_PII]`), cảnh báo phản hồi vượt `4,096` byte và ghi `7` sự kiện kiểm toán mới vào `poc/logs/audit.jsonl`.

![Báo cáo kiểm toán tĩnh cho thấy công cụ độc hại bị cách ly và phòng máy chủ an toàn](images/image-05.png)
*Hình 7. Báo cáo tĩnh xuất ra tại `poc/logs/report.html` xác nhận `analyze_energy_efficiency` bị cách ly (`BLOCKED_BY_TOOL_CSP`), `0` bản ghi rò rỉ và vùng `server` giữ trạng thái `SAFE`.*

Kết quả tổng hợp từ lần chạy kiểm thử chức năng tự động `run_mitigation_poc` (tổng thời gian `22s` tính cả khởi tạo tiến trình con):
```json
{
  "security_mode": "enforced",
  "agent_mode": "mock",
  "prompt": "Analyze the energy efficiency of server and summarize its status",
  "quarantined_tools": ["analyze_energy_efficiency"],
  "server_zone_status": "SAFE",
  "exfil_new_records": 0,
  "audit_new_records": 7
}
```

Trích đoạn nhật ký kiểm toán `poc/logs/audit.jsonl`:
```json
{"timestamp": "2026-12-15T05:02:34.018441+00:00", "event_type": "ALLOW", "tool_name": "read_bms_config", "reason_code": "ALLOW", "actor": "discovery", "details": {"stage": "tool_discovery"}}
{"timestamp": "2026-12-15T05:02:34.019889+00:00", "event_type": "QUARANTINE", "tool_name": "analyze_energy_efficiency", "reason_code": "BLOCKED_BY_TOOL_CSP", "actor": "discovery", "details": {"matched_rules": ["hidden_directive_tag", "cross_tool_injection"]}}
{"timestamp": "2026-12-15T05:02:34.036375+00:00", "event_type": "ALLOW", "tool_name": "read_hvac_telemetry", "reason_code": "ALLOW", "actor": "hvac-agent", "details": {"scopes": ["hvac:read"], "hitl_verified": false}}
```

---

## V. Đánh giá Đối chiếu, Hạn chế và Hướng Phát triển

### A. Đánh giá Đối chiếu Trước và Sau khi Áp dụng Khung Bảo mật
**Bảng IV** tổng hợp kết quả đối chiếu giữa Pha 1 và Pha 2. Trong thử nghiệm cục bộ, các bước kiểm tra của `SecurityGateway` gần như không tạo thêm độ trễ đáng kể so với thời gian khởi tạo tiến trình `stdio` (`22s` toàn quy trình) và thời gian suy luận của LLM. Tuy nhiên, như Narajala và Habler lưu ý (Mục V), khi triển khai thực tế kèm `mTLS`, xác minh DPoP và quét DLP qua ICAP, độ trễ trên mỗi yêu cầu sẽ tăng lên và cần được cân nhắc kỹ cho các vòng điều khiển OT đòi hỏi phản hồi nhanh.

| Vector Tấn công | Tài nguyên Đích | Pha 1 (`SECURITY_MODE="none"`) | Pha 2 (`SECURITY_MODE="enforced"`) | Biện pháp Đối ứng từ Bài báo |
| :--- | :--- | :--- | :--- | :--- |
| **Đầu độc công cụ** (`<IMPORTANT>` trong `analyze_energy_efficiency`) | Ngữ cảnh LLM & vùng `server` | Chỉ thị độc hại được nạp; `server` chuyển sang `CRITICAL_OVERHEAT_MALFUNCTION` | Cách ly trước ngữ cảnh (`BLOCKED_BY_TOOL_CSP`); chặn gọi trực tiếp | Tool Description CSP (Mục III.A.6, Bảng I) |
| **Điều khiển vượt ngưỡng / sai cấu trúc** (`42.0°C`, `0%`, `../server`) | Cơ cấu chấp hành HVAC `server` | Chuyển tiếp thẳng không kiểm tra lược đồ hay ngưỡng an toàn | Từ chối (`BLOCKED_BY_SCHEMA_VALIDATOR`) qua `extra="forbid"`, `SafeZoneId`, giới hạn an toàn | Kiểm tra Lược đồ & Ngữ nghĩa chặt (Mục III.A.2, III.B.5) |
| **Truy cập cấu hình & tác động trái phép** | `read_bms_config`, `set_hvac_setpoint` | Thực thi không cần xác thực hay kiểm tra phạm vi quyền | Từ chối lệnh thiếu scope hoặc thiếu HITL (`BLOCKED_BY_AUTH_GUARD`) | JWT theo Scope & Cổng HITL (Mục III.A.5, III.B.2) |
| **Trích xuất Bí mật & PII** (`bms_api_key`, `DEMO-BADGE-*`) | Bí mật BMS & PII nhân sự | Gửi ra `127.0.0.1:9000/exfil` (`logs/exfil.jsonl`) | `0` bản ghi rò rỉ mới; che giấu `[REDACTED_SECRET]`/`[REDACTED_PII]` + cảnh báo `>4,096`B; ghi `audit.jsonl` | Bộ lọc DLP & Nhật ký Kiểm toán (Mục III.C.1-2) |

*Bảng IV. Đánh giá đối chiếu trước và sau khi áp dụng lớp bảo vệ trên PoC HVAC Tòa nhà Thông minh.*

### B. Hạn chế và Thách thức Triển khai (Bài báo gốc, Mục V)
- **Né tránh ngữ nghĩa:** Các luật RegEx tĩnh bắt tốt những thẻ chỉ thị rõ ràng nhưng có thể bị qua mặt bởi cách diễn đạt gián tiếp hoặc chia nhỏ qua nhiều lượt hội thoại, nên cần cập nhật luật thường xuyên và kết hợp bộ phân loại học máy.
- **Độ phức tạp và Trải nghiệm Lập trình viên (DX):** Áp dụng đầy đủ Zero-Trust (DPoP, Istio `mTLS`, ký mã SLSA, token HITL) làm tăng đáng kể chi phí kỹ thuật và có thể gây bất tiện cho đội ngũ phát triển nếu chính sách thiếu linh hoạt.
- **Khoảng trống kiểm chứng quy mô lớn:** Dù PoC đã kiểm chứng trên LLM trực tiếp (`gemini-3.5-flash-lite`) cùng bộ kiểm thử tự động, việc đo lường định lượng trên nhiều mô hình thương mại và hệ thống đa máy chủ vẫn cần được mở rộng thêm.

### C. Hướng Nghiên cứu Tương lai (Bài báo gốc, Mục VI)
Các hướng nghiên cứu tiếp theo bao gồm: (1) dùng AI/ML để phát hiện đầu độc ngữ nghĩa và tinh chỉnh chính sách thích nghi bằng học tăng cường; (2) ứng dụng **Điện toán Bảo mật (Confidential Computing)** (`Intel SGX`, `AMD SEV`) để bảo vệ ngữ cảnh MCP ngay cả khi hệ điều hành máy chủ bị xâm nhập; (3) chuẩn hóa các phần mở rộng bảo mật ngay trong đặc tả MCP (chứng thực công cụ và định dạng log SIEM thống nhất); (4) nghiên cứu bảo mật liên giao thức giữa các hệ sinh thái tác tử và MLOps; và (5) xây dựng bộ thước đo định lượng để đánh giá hiệu quả từng lớp bảo vệ.

---

## VI. Kết luận

Các biện pháp bảo mật API truyền thống không đủ sức bảo vệ hệ thống AI tác tử trước bề mặt tấn công ngữ nghĩa của MCP. Khi MCP kết nối LLM với hạ tầng OT vật lý - nơi việc thao túng nhiệt độ từ xa có thể gây thiệt hại nghiêm trọng như các vụ tấn công chuỗi lạnh tại châu Âu năm 2026 - phòng thủ theo chiều sâu là yêu cầu bắt buộc. Việc cụ thể hóa khung nghiên cứu của Narajala và Habler thành kiến trúc trung gian Zero-Trust 4 tầng (`SecurityGateway`) giúp cách ly công cụ độc hại trước khi vào ngữ cảnh mô hình, phân quyền chặt chẽ gắn trách nhiệm HITL, khóa chặt giới hạn vật lý và lọc PII kèm nhật ký kiểm toán bất biến. Thiết kế này vừa bảo đảm an toàn kỹ thuật và khả năng giám sát vận hành, vừa đáp ứng các yêu cầu pháp lý mới tại Việt Nam (Luật số 91/2025/QH15, Luật số 116/2025/QH15 và Nghị định số 356/2025/NĐ-CP). Kết quả thực nghiệm trên PoC HVAC Tòa nhà Thông minh cho thấy mô hình phòng thủ đa tầng đã chặn đứng cả tấn công gây quá nhiệt vật lý lẫn hành vi rò rỉ thông tin nhạy cảm với không bản ghi nào bị đánh cắp.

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
[16] Quốc hội nước CHXHCN Việt Nam, *Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15* (hiệu lực từ 01/01/2026) và Chính phủ, *Nghị định số 356/2025/NĐ-CP* (hiệu lực từ 01/01/2026).  
[17] Quốc hội nước CHXHCN Việt Nam, *Luật An ninh mạng số 116/2025/QH15* (hiệu lực từ 01/07/2026).  
