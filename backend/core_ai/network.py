import math
import torch
import torch.nn as nn
import torch.nn.functional as F


class ConvBlock(nn.Module):
    def __init__(self, in_c, out_c, kernel=(3, 3), stride=(1, 1), padding=(1, 1), groups=1):
        super().__init__()
        self.conv = nn.Conv2d(in_c, out_c, kernel, stride, padding, groups=groups, bias=False)
        self.bn = nn.BatchNorm2d(out_c)
        self.act = nn.PReLU(out_c)

    def forward(self, x):
        return self.act(self.bn(self.conv(x)))


class DepthwiseSeparableBlock(nn.Module):
    def __init__(self, in_c, out_c, stride=1):
        super().__init__()
        self.dw = ConvBlock(in_c, in_c, kernel=(3, 3), stride=stride, padding=(1, 1), groups=in_c)
        self.pw = nn.Sequential(
            nn.Conv2d(in_c, out_c, kernel_size=1, bias=False),
            nn.BatchNorm2d(out_c)
        )

    def forward(self, x):
        return self.pw(self.dw(x))


class ResidualBottleneck(nn.Module):
    def __init__(self, channels, expansion=2):
        super().__init__()
        hidden = channels * expansion
        self.block = nn.Sequential(
            ConvBlock(channels, hidden, kernel=(1, 1), padding=(0, 0)),
            ConvBlock(hidden, hidden, kernel=(3, 3), padding=(1, 1), groups=hidden),
            nn.Conv2d(hidden, channels, kernel_size=1, bias=False),
            nn.BatchNorm2d(channels)
        )

    def forward(self, x):
        return x + self.block(x)


class CoreMobileFaceNet(nn.Module):
    """
    Mạng CNN trích xuất đặc trưng khuôn mặt tự xây dựng từ đầu.
    Input: (Batch, 3, 112, 112) -> Output: Vector đặc trưng 128 chiều chuẩn hóa L2.
    """
    def __init__(self, embedding_dim: int = 128):
        super().__init__()
        self.features = nn.Sequential(
            ConvBlock(3, 64, kernel=(3, 3), stride=(2, 2), padding=(1, 1)),
            ConvBlock(64, 64, kernel=(3, 3), stride=(1, 1), padding=(1, 1), groups=64),
            DepthwiseSeparableBlock(64, 64, stride=2),
            ResidualBottleneck(64, expansion=2),
            DepthwiseSeparableBlock(64, 128, stride=2),
            ResidualBottleneck(128, expansion=2),
            DepthwiseSeparableBlock(128, 128, stride=2),
            ResidualBottleneck(128, expansion=2),
            ConvBlock(128, 256, kernel=(1, 1), padding=(0, 0)),
            nn.Conv2d(256, 256, kernel_size=7, groups=256, bias=False),
            nn.BatchNorm2d(256)
        )
        self.fc = nn.Linear(256, embedding_dim, bias=False)
        self.bn_out = nn.BatchNorm1d(embedding_dim)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.features(x)
        x = x.view(x.size(0), -1)
        x = self.bn_out(self.fc(x))
        return F.normalize(x, p=2, dim=1)


class ArcFaceMarginLoss(nn.Module):
    """
    Tự cài đặt hàm mất mát Additive Angular Margin Loss (ArcFace):
    L = -log( exp(s * cos(theta_yi + m)) / (exp(s * cos(theta_yi + m)) + sum(exp(s * cos(theta_j)))) )
    """
    def __init__(self, embedding_dim: int, num_classes: int, s: float = 30.0, m: float = 0.50):
        super().__init__()
        self.s = s
        self.m = m
        self.weight = nn.Parameter(torch.FloatTensor(num_classes, embedding_dim))
        nn.init.xavier_uniform_(self.weight)

        self.cos_m = math.cos(m)
        self.sin_m = math.sin(m)
        self.th = math.cos(math.pi - m)
        self.mm = math.sin(math.pi - m) * m

    def forward(self, embeddings: torch.Tensor, labels: torch.Tensor) -> torch.Tensor:
        cosine = F.linear(embeddings, F.normalize(self.weight, p=2, dim=1))
        cosine = cosine.clamp(-1.0 + 1e-6, 1.0 - 1e-6)
        sine = torch.sqrt(1.0 - torch.pow(cosine, 2))

        phi = cosine * self.cos_m - sine * self.sin_m
        phi = torch.where(cosine > self.th, phi, cosine - self.mm)

        one_hot = torch.zeros_like(cosine)
        one_hot.scatter_(1, labels.view(-1, 1).long(), 1.0)

        logits = (one_hot * phi) + ((1.0 - one_hot) * cosine)
        logits *= self.s
        return F.cross_entropy(logits, labels)