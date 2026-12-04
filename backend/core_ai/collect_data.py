import os
import cv2
from preprocessor import detect_and_crop_face


def collect_faces(person_name: str, num_samples: int = 40):
    save_dir = os.path.join("dataset", person_name)
    os.makedirs(save_dir, exist_ok=True)

    cap = cv2.VideoCapture(0)
    count = 0
    print(f"Đang mở webcam thu thập {num_samples} ảnh cho '{person_name}'. Nhấn 'q' để dừng.")

    while cap.isOpened() and count < num_samples:
        ret, frame = cap.read()
        if not ret:
            break

        face_crop = detect_and_crop_face(frame)
        if face_crop.shape[0] != frame.shape[0]:  # Đã tìm thấy khuôn mặt
            count += 1
            file_path = os.path.join(save_dir, f"{person_name}_{count:03d}.jpg")
            cv2.imwrite(file_path, cv2.resize(face_crop, (112, 112)))

        cv2.putText(frame, f"Da chup: {count}/{num_samples}", (20, 40),
                    cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 0), 2)
        cv2.imshow("Thu thap du lieu huan luyen", frame)

        if cv2.waitKey(100) & 0xFF == ord("q"):
            break

    cap.release()
    cv2.destroyAllWindows()
    print(f"Hoàn tất! Đã lưu {count} ảnh tại {save_dir}")


if __name__ == "__main__":
    name = input("Nhập tên thư mục người dùng (không dấu, VD: hieu): ").strip()
    collect_faces(name, num_samples=40)