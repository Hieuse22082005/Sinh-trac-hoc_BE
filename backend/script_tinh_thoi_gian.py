# script_tinh_thoi_gian.py

def format_time(seconds):
    if seconds < 1:
        return f"Khoảng {seconds:.2f} giây"
    elif seconds < 60:
        return f"Khoảng {int(seconds)} giây"
    elif seconds < 3600:
        return f"Khoảng {seconds/60:.1f} phút"
    elif seconds < 86400:
        return f"Khoảng {seconds/3600:.1f} giờ"
    else:
        return f"Khoảng {seconds/86400:.1f} ngày"

# 1. Định nghĩa không gian khóa (5 từ, chọn từ 31 từ)
N = 31 ** 5
print(f"Tổng số tổ hợp khóa chủ (N) = 31^5 = {N:,} tổ hợp\n")

# 2. Định nghĩa các kịch bản tốc độ (lượt thử/giây)
kich_ban = [
    {
        "ten": "Một CPU (Thuật toán cũ, VD: MD5)",
        "toc_do": 1_000_000,
        "he_so_cham": 1
    },
    {
        "ten": "GPU chuyên dụng (Thuật toán cũ)",
        "toc_do": 1_000_000_000,
        "he_so_cham": 1
    },
    {
        "ten": "CPU chạy PBKDF2 (600.000 vòng)",
        "toc_do": 1_000_000,
        "he_so_cham": 200_000 # Chậm hơn 200 nghìn lần so với MD5
    },
    {
        "ten": "GPU chạy PBKDF2 (600.000 vòng)",
        "toc_do": 1_000_000_000,
        "he_so_cham": 200_000
    }
]

# 3. In bảng kết quả
print(f"{'Kịch bản':<35} | {'Tốc độ gốc (thử/giây)':<25} | {'Thời gian vét cạn tối đa'}")
print("-" * 90)

for kb in kich_ban:
    # Tính tốc độ thực tế sau khi áp dụng thuật toán làm chậm
    toc_do_thuc = kb["toc_do"] / kb["he_so_cham"]
    
    # Thời gian vét cạn = Tổng số tổ hợp / Tốc độ thực tế
    thoi_gian_giay = N / toc_do_thuc
    
    print(f"{kb['ten']:<35} | {kb['toc_do']:<25,} | {format_time(thoi_gian_giay)}")