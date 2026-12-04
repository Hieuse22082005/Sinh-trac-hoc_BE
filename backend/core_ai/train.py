import os
import sys
import glob
import numpy as np
import cv2
import torch
from torch.utils.data import Dataset, DataLoader

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from core.database import supabase
from network import CoreMobileFaceNet, ArcFaceMarginLoss
from preprocessor import preprocess_face


class FaceDataset(Dataset):
    def __init__(self, root_dir: str):
        self.cached_tensors = []
        self.labels = []
        classes = sorted([d for d in os.listdir(root_dir) if os.path.isdir(os.path.join(root_dir, d))])
        self.class_to_idx = {cls_name: idx for idx, cls_name in enumerate(classes)}

        print("Đang tiền xử lý và nạp ảnh vào RAM...")
        for cls_name in classes:
            label = self.class_to_idx[cls_name]
            for img_path in glob.glob(os.path.join(root_dir, cls_name, "*.*")):
                # Đọc file an toàn trên Windows kể cả tên thư mục có dấu (Rômulo)
                raw_bytes = np.fromfile(img_path, dtype=np.uint8)
                img = cv2.imdecode(raw_bytes, cv2.IMREAD_COLOR)
                if img is None:
                    continue
                processed = preprocess_face(img)  # (3, 112, 112)
                self.cached_tensors.append(processed)
                self.labels.append(label)

    def __len__(self):
        return len(self.cached_tensors)

    def __getitem__(self, idx):
        tensor_np = self.cached_tensors[idx].copy()
        # Data Augmentation: Lật ngang ngẫu nhiên trục W (axis=2) ngay trên Tensor
        if torch.rand(1).item() > 0.5:
            tensor_np = tensor_np[:, :, ::-1].copy()
        return torch.tensor(tensor_np, dtype=torch.float32), torch.tensor(self.labels[idx], dtype=torch.long)


def train_model(dataset_dir="dataset", save_path="../weights/core_biometric_model.pth", epochs=35):
    os.makedirs(os.path.dirname(save_path), exist_ok=True)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    dataset = FaceDataset(dataset_dir)
    num_classes = len(dataset.class_to_idx)
    if num_classes < 2:
        raise ValueError("Cần ít nhất 2 thư mục người khác nhau trong dataset/!")

    batch_size = min(32, len(dataset))
    loader = DataLoader(dataset, batch_size=batch_size, shuffle=True, drop_last=(len(dataset) > batch_size))

    model = CoreMobileFaceNet(embedding_dim=128).to(device)
    criterion = ArcFaceMarginLoss(embedding_dim=128, num_classes=num_classes, s=30.0, m=0.5).to(device)
    optimizer = torch.optim.AdamW(list(model.parameters()) + list(criterion.parameters()), lr=1e-3, weight_decay=1e-4)

    print(f"Bắt đầu tự huấn luyện trên {device} với {len(dataset)} ảnh ({num_classes} danh tính)...")
    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        for imgs, labels in loader:
            imgs, labels = imgs.to(device), labels.to(device)
            optimizer.zero_grad()
            embeddings = model(imgs)
            loss = criterion(embeddings, labels)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()
        print(f"Epoch [{epoch:02d}/{epochs}] - ArcFace Loss: {total_loss / len(loader):.4f}")

    torch.save(model.state_dict(), save_path)
    print(f"Đã lưu trọng số mô hình tại: {save_path}")

    try:
        with open(save_path, "rb") as f:
            model_bytes = f.read()
        supabase.storage.from_("ai_models").upload(
            path="core_biometric_model.pth",
            file=model_bytes,
            file_options={"upsert": "true", "content-type": "application/octet-stream"}
        )
        print("[SUPABASE STORAGE] Đã đồng bộ file core_biometric_model.pth lên đám mây!")
    except Exception as e:
        print(f"[LƯU Ý] Không thể upload model lên Supabase Storage: {e}")


if __name__ == "__main__":
    train_model()