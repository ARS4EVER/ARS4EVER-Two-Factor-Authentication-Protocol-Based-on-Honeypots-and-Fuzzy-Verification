#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
一石二鸟双因子身份认证系统 - 完整集成GUI界面
基于论文 "Two Birds with One Stone" 方案设计
所有功能集成于一体：服务器、客户端、本地模式
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import messagebox
import threading
import time
import logging
import socket
import sys
from typing import Optional, Dict, Any
from datetime import datetime

from auth_system import (
    CryptoCore,
    SmartCard,
    AuthenticationServer,
    ChannelFactory,
    AuthenticationProtocol,
    db_manager,
    DatabaseManager,
)

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
logger = logging.getLogger(__name__)

# 设置主题
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class LogHandler(logging.Handler):
    """日志处理器 - 重定向到GUI"""
    
    def __init__(self, callback):
        super().__init__()
        self.callback = callback
        
    def emit(self, record):
        msg = self.format(record)
        try:
            self.callback(msg)
        except:
            pass


class IntegratedAuthSystem:
    """完整集成的身份认证系统GUI"""
    
    def __init__(self):
        # 主窗口
        self.root = ctk.CTk()
        self.root.title("一石二鸟双因子身份认证系统 - 完整集成版")
        self.root.geometry("1100x750")
        self.root.resizable(True, True)
        
        # 核心组件
        self.crypto = CryptoCore()
        self.server: Optional[AuthenticationServer] = None
        self.current_card: Optional[SmartCard] = None
        self.current_username: Optional[str] = None
        self.session_key: Optional[bytes] = None
        
        # 网络组件
        self.tcp_server = None
        self.client_channel = None
        self.client_protocol = None
        
        # 运行状态
        self.server_running = False
        self.client_connected = False
        self.running_mode = "local"  # local, server, client
        
        # 智能卡存储（本地模式）
        self.local_cards: Dict[str, SmartCard] = {}
        
        # 创建界面
        self._create_ui()
        
        # 设置日志
        self._setup_logging()
        
        # 初始化本地服务器
        self._init_local_server()
        
    def _create_ui(self):
        """创建完整界面"""
        # 主容器
        self.main_frame = ctk.CTkFrame(self.root, corner_radius=15)
        self.main_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # 顶部控制栏
        self._create_control_bar()
        
        # 选项卡
        self.tabview = ctk.CTkTabview(self.main_frame, corner_radius=10)
        self.tabview.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # 添加标签页
        self.tabview.add("用户认证")
        self.tabview.add("账户管理")
        self.tabview.add("服务器管理")
        self.tabview.add("系统监控")
        self.tabview.add("帮助文档")
        
        # 创建各标签页内容
        self._create_auth_tab()
        self._create_account_tab()
        self._create_server_tab()
        self._create_monitor_tab()
        self._create_help_tab()
        
    def _create_control_bar(self):
        """创建顶部控制栏 - 完整集成所有操作"""
        control_frame = ctk.CTkFrame(self.main_frame, corner_radius=10)
        control_frame.pack(fill=tk.X, padx=10, pady=(10, 5))
        
        # 第一行：模式和状态
        row1 = ctk.CTkFrame(control_frame, fg_color="transparent")
        row1.pack(fill=tk.X, padx=15, pady=(12, 5))
        
        # 运行模式选择
        ctk.CTkLabel(row1, text="运行模式:", font=ctk.CTkFont(size=12, weight="bold")).pack(side=tk.LEFT, padx=(0, 10))
        
        self.mode_var = ctk.StringVar(value="local")
        modes = [("本地模式", "local"), ("服务器模式", "server"), ("客户端模式", "client")]
        
        for text, value in modes:
            rb = ctk.CTkRadioButton(row1, text=text, variable=self.mode_var, 
                                    value=value, command=self._on_mode_change,
                                    font=ctk.CTkFont(size=11))
            rb.pack(side=tk.LEFT, padx=8)
        
        # 状态指示器
        self.status_indicator = ctk.CTkLabel(row1, text="●", font=ctk.CTkFont(size=18), text_color="green")
        self.status_indicator.pack(side=tk.LEFT, padx=(30, 5))
        
        self.status_label = ctk.CTkLabel(row1, text="本地模式运行中", font=ctk.CTkFont(size=12))
        self.status_label.pack(side=tk.LEFT, padx=5)
        
        # 第二行：服务器配置和操作按钮
        row2 = ctk.CTkFrame(control_frame, fg_color="transparent")
        row2.pack(fill=tk.X, padx=15, pady=(5, 12))
        
        # 服务器配置
        ctk.CTkLabel(row2, text="服务器:", font=ctk.CTkFont(size=11)).pack(side=tk.LEFT, padx=(0, 5))
        
        self.ctrl_addr = ctk.CTkEntry(row2, width=120, placeholder_text="IP地址")
        self.ctrl_addr.insert(0, "localhost")
        self.ctrl_addr.pack(side=tk.LEFT, padx=5)
        
        ctk.CTkLabel(row2, text=":", font=ctk.CTkFont(size=11)).pack(side=tk.LEFT, padx=0)
        
        self.ctrl_port = ctk.CTkEntry(row2, width=70, placeholder_text="端口")
        self.ctrl_port.insert(0, "8888")
        self.ctrl_port.pack(side=tk.LEFT, padx=5)
        
        # 操作按钮组
        btn_frame = ctk.CTkFrame(row2, fg_color="transparent")
        btn_frame.pack(side=tk.RIGHT, padx=0)
        
        self.action_btn = ctk.CTkButton(btn_frame, text="启动服务器", width=100, height=30, 
                                         fg_color="green", command=self._on_action)
        self.action_btn.pack(side=tk.LEFT, padx=3)
        
        ctk.CTkButton(btn_frame, text="停止", width=60, height=30, fg_color="red",
                      command=self._on_stop).pack(side=tk.LEFT, padx=3)
        
        # 快速操作提示
        self.quick_tip = ctk.CTkLabel(row2, text="本地模式：注册/登录直接可用", 
                                        font=ctk.CTkFont(size=9), text_color="gray")
        self.quick_tip.pack(side=tk.LEFT, padx=20)
        
    def _on_stop(self):
        """停止服务器或断开连接"""
        if self.running_mode == "server":
            self._stop_server()
        elif self.running_mode == "client":
            self._disconnect_server()
            
    def _create_auth_tab(self):
        """用户认证标签页 - 完整集成所有操作"""
        frame = self.tabview.tab("用户认证")
        
        # 顶部连接状态条
        conn_bar = ctk.CTkFrame(frame, corner_radius=8, height=40)
        conn_bar.pack(fill=tk.X, padx=10, pady=(10, 5))
        conn_bar.pack_propagate(False)
        
        # 连接状态指示
        ctk.CTkLabel(conn_bar, text="当前状态:", font=ctk.CTkFont(size=11)).pack(side=tk.LEFT, padx=10, pady=8)
        
        self.auth_conn_status = ctk.CTkLabel(conn_bar, text="●", font=ctk.CTkFont(size=14), text_color="green")
        self.auth_conn_status.pack(side=tk.LEFT, padx=2)
        
        self.auth_conn_text = ctk.CTkLabel(conn_bar, text="本地模式 - 可注册/登录", font=ctk.CTkFont(size=11))
        self.auth_conn_text.pack(side=tk.LEFT, padx=5)
        
        # 快速连接按钮
        self.quick_connect_btn = ctk.CTkButton(conn_bar, text="连接服务器", width=100, height=24,
                                               command=self._quick_connect)
        self.quick_connect_btn.pack(side=tk.RIGHT, padx=10, pady=5)
        
        # 左右分割
        left_frame = ctk.CTkFrame(frame, corner_radius=10)
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        right_frame = ctk.CTkFrame(frame, corner_radius=10)
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # 左侧：注册
        self._create_register_panel(left_frame)
        
        # 右侧：登录
        self._create_login_panel(right_frame)
        
        # 底部操作日志
        log_frame = ctk.CTkFrame(frame, corner_radius=10)
        log_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ctk.CTkLabel(log_frame, text="操作日志", font=ctk.CTkFont(size=11, weight="bold")).pack(pady=5)
        
        self.operation_log = ctk.CTkTextbox(log_frame, height=80, font=ctk.CTkFont(family="Consolas", size=9))
        self.operation_log.pack(fill=tk.X, padx=10, pady=5)
        self.operation_log.configure(state="disabled")
        
    def _create_register_panel(self, parent):
        """注册面板"""
        header = ctk.CTkFrame(parent, corner_radius=8, fg_color="#1f6aa5")
        header.pack(fill=tk.X, padx=10, pady=(10, 5))
        ctk.CTkLabel(header, text="用户注册", font=ctk.CTkFont(size=15, weight="bold"),
                     text_color="white").pack(pady=8)
        
        form = ctk.CTkFrame(parent, fg_color="transparent")
        form.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)
        
        # 用户名
        ctk.CTkLabel(form, text="用户名:", width=80, anchor="w").grid(row=0, column=0, pady=6)
        self.reg_username = ctk.CTkEntry(form, width=200, placeholder_text="输入用户名")
        self.reg_username.grid(row=0, column=1, pady=6, padx=5)
        
        # 密码
        ctk.CTkLabel(form, text="密码:", width=80, anchor="w").grid(row=1, column=0, pady=6)
        self.reg_password = ctk.CTkEntry(form, width=200, show="*", placeholder_text="至少8字符")
        self.reg_password.grid(row=1, column=1, pady=6, padx=5)
        
        # 确认密码
        ctk.CTkLabel(form, text="确认密码:", width=80, anchor="w").grid(row=2, column=0, pady=6)
        self.reg_confirm = ctk.CTkEntry(form, width=200, show="*", placeholder_text="再次输入")
        self.reg_confirm.grid(row=2, column=1, pady=6, padx=5)
        
        # 高熵值
        ctk.CTkLabel(form, text="高熵熵值:", width=80, anchor="w").grid(row=3, column=0, pady=6)
        self.reg_entropy = ctk.CTkEntry(form, width=200, placeholder_text="至少32字符")
        self.reg_entropy.grid(row=3, column=1, pady=6, padx=5)
        
        ctk.CTkLabel(form, text="用于保护智能卡密钥", font=ctk.CTkFont(size=9),
                     text_color="gray").grid(row=4, column=1, sticky="w", padx=5)
        
        # 按钮
        ctk.CTkButton(form, text="注册并激活智能卡", width=180, height=35,
                      command=self._on_register).grid(row=5, column=0, columnspan=2, pady=15)
        
        self.reg_status = ctk.CTkLabel(form, text="", font=ctk.CTkFont(size=10))
        self.reg_status.grid(row=6, column=0, columnspan=2)
        
        # 智能卡信息显示
        card_frame = ctk.CTkFrame(parent, corner_radius=8)
        card_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        ctk.CTkLabel(card_frame, text="智能卡信息", font=ctk.CTkFont(size=11, weight="bold")).pack(pady=5)
        
        self.card_info = ctk.CTkTextbox(card_frame, height=100, font=ctk.CTkFont(size=10))
        self.card_info.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        self.card_info.configure(state="disabled")
        
    def _create_login_panel(self, parent):
        """登录面板"""
        header = ctk.CTkFrame(parent, corner_radius=8, fg_color="#2da44e")
        header.pack(fill=tk.X, padx=10, pady=(10, 5))
        ctk.CTkLabel(header, text="用户登录", font=ctk.CTkFont(size=15, weight="bold"),
                     text_color="white").pack(pady=8)
        
        form = ctk.CTkFrame(parent, fg_color="transparent")
        form.pack(fill=tk.X, padx=15, pady=10)
        
        # 用户名
        ctk.CTkLabel(form, text="用户名:", width=80, anchor="w").grid(row=0, column=0, pady=6)
        self.login_username = ctk.CTkEntry(form, width=200, placeholder_text="输入用户名")
        self.login_username.grid(row=0, column=1, pady=6, padx=5)
        
        # 密码
        ctk.CTkLabel(form, text="密码:", width=80, anchor="w").grid(row=1, column=0, pady=6)
        self.login_password = ctk.CTkEntry(form, width=200, show="*", placeholder_text="输入密码")
        self.login_password.grid(row=1, column=1, pady=6, padx=5)
        
        # 登录按钮
        ctk.CTkButton(form, text="登录认证", width=180, height=35,
                      command=self._on_login).grid(row=2, column=0, columnspan=2, pady=12)
        
        self.login_status = ctk.CTkLabel(form, text="", font=ctk.CTkFont(size=10))
        self.login_status.grid(row=3, column=0, columnspan=2)
        
        # 认证结果
        result_frame = ctk.CTkFrame(parent, corner_radius=8)
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        ctk.CTkLabel(result_frame, text="认证结果", font=ctk.CTkFont(size=11, weight="bold")).pack(pady=5)
        
        self.login_result = ctk.CTkTextbox(result_frame, height=150, font=ctk.CTkFont(size=10))
        self.login_result.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        self.login_result.configure(state="disabled")
        
        # 会话操作
        session_frame = ctk.CTkFrame(parent, corner_radius=8)
        session_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ctk.CTkLabel(session_frame, text="会话操作", font=ctk.CTkFont(size=11, weight="bold")).pack(pady=5)
        
        btn_frame = ctk.CTkFrame(session_frame, fg_color="transparent")
        btn_frame.pack(pady=5)
        
        ctk.CTkButton(btn_frame, text="验证会话密钥", width=100,
                      command=self._verify_session).pack(side=tk.LEFT, padx=5)
        ctk.CTkButton(btn_frame, text="清除会话", width=100,
                      command=self._clear_session).pack(side=tk.LEFT, padx=5)
        
    def _create_account_tab(self):
        """账户管理标签页"""
        frame = self.tabview.tab("账户管理")
        
        # 查询区
        query_frame = ctk.CTkFrame(frame, corner_radius=10)
        query_frame.pack(fill=tk.X, padx=15, pady=10)
        
        ctk.CTkLabel(query_frame, text="用户名:", width=80).grid(row=0, column=0, padx=10, pady=10)
        self.acc_username = ctk.CTkEntry(query_frame, width=180, placeholder_text="输入用户名")
        self.acc_username.grid(row=0, column=1, padx=5, pady=10)
        
        ctk.CTkButton(query_frame, text="查询", width=80,
                      command=self._query_account).grid(row=0, column=2, padx=10)
        ctk.CTkButton(query_frame, text="列出所有", width=80,
                      command=self._list_accounts).grid(row=0, column=3, padx=5)
        
        # 账户信息
        info_frame = ctk.CTkFrame(frame, corner_radius=10)
        info_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)
        
        self.acc_info = ctk.CTkTextbox(info_frame, font=ctk.CTkFont(size=11))
        self.acc_info.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        self.acc_info.configure(state="disabled")
        
        # 操作按钮
        btn_frame = ctk.CTkFrame(frame, fg_color="transparent")
        btn_frame.pack(pady=10)
        
        ctk.CTkButton(btn_frame, text="暂停账户", width=100, fg_color="orange",
                      command=self._suspend_account).pack(side=tk.LEFT, padx=8)
        ctk.CTkButton(btn_frame, text="恢复账户", width=100, fg_color="green",
                      command=self._unsuspend_account).pack(side=tk.LEFT, padx=8)
        ctk.CTkButton(btn_frame, text="删除账户", width=100, fg_color="red",
                      command=self._delete_account).pack(side=tk.LEFT, padx=8)
        ctk.CTkButton(btn_frame, text="导出智能卡", width=100,
                      command=self._export_card).pack(side=tk.LEFT, padx=8)
        
    def _create_server_tab(self):
        """服务器管理标签页"""
        frame = self.tabview.tab("服务器管理")
        
        # 服务器配置
        config_frame = ctk.CTkFrame(frame, corner_radius=10)
        config_frame.pack(fill=tk.X, padx=15, pady=10)
        
        ctk.CTkLabel(config_frame, text="服务器配置", 
                     font=ctk.CTkFont(size=13, weight="bold")).pack(pady=10)
        
        cfg_form = ctk.CTkFrame(config_frame, fg_color="transparent")
        cfg_form.pack(fill=tk.X, padx=20, pady=10)
        
        # 绑定地址
        ctk.CTkLabel(cfg_form, text="绑定地址:", width=100, anchor="w").grid(row=0, column=0, pady=8)
        self.bind_addr = ctk.CTkEntry(cfg_form, width=150)
        self.bind_addr.insert(0, "0.0.0.0")
        self.bind_addr.grid(row=0, column=1, pady=8, padx=5)
        
        # 端口
        ctk.CTkLabel(cfg_form, text="端口:", width=100, anchor="w").grid(row=0, column=2, pady=8)
        self.bind_port = ctk.CTkEntry(cfg_form, width=80)
        self.bind_port.insert(0, "8888")
        self.bind_port.grid(row=0, column=3, pady=8, padx=5)
        
        # 安全参数
        ctk.CTkLabel(cfg_form, text="n_0 (模糊验证):", width=120, anchor="w").grid(row=1, column=0, pady=8)
        self.n0_param = ctk.CTkEntry(cfg_form, width=80)
        self.n0_param.insert(0, "256")
        self.n0_param.grid(row=1, column=1, pady=8, padx=5)
        
        ctk.CTkLabel(cfg_form, text="m_0 (蜜罐数):", width=120, anchor="w").grid(row=1, column=2, pady=8)
        self.m0_param = ctk.CTkEntry(cfg_form, width=80)
        self.m0_param.insert(0, "10")
        self.m0_param.grid(row=1, column=3, pady=8, padx=5)
        
        # 服务器控制
        ctrl_frame = ctk.CTkFrame(frame, corner_radius=10)
        ctrl_frame.pack(fill=tk.X, padx=15, pady=10)
        
        ctk.CTkLabel(ctrl_frame, text="服务器控制", 
                     font=ctk.CTkFont(size=13, weight="bold")).pack(pady=10)
        
        ctrl_btns = ctk.CTkFrame(ctrl_frame, fg_color="transparent")
        ctrl_btns.pack(pady=10)
        
        self.server_btn = ctk.CTkButton(ctrl_btns, text="启动服务器", width=120, fg_color="green",
                                        command=self._start_server)
        self.server_btn.pack(side=tk.LEFT, padx=10)
        
        ctk.CTkButton(ctrl_btns, text="停止服务器", width=120, fg_color="red",
                      command=self._stop_server).pack(side=tk.LEFT, padx=10)
        
        ctk.CTkButton(ctrl_btns, text="重启服务器", width=120,
                      command=self._restart_server).pack(side=tk.LEFT, padx=10)
        
        # 服务器状态
        status_frame = ctk.CTkFrame(frame, corner_radius=10)
        status_frame.pack(fill=tk.X, padx=15, pady=10)
        
        ctk.CTkLabel(status_frame, text="服务器状态", 
                     font=ctk.CTkFont(size=13, weight="bold")).pack(pady=10)
        
        self.server_status = ctk.CTkLabel(status_frame, text="未启动", 
                                           font=ctk.CTkFont(size=12))
        self.server_status.pack(pady=5)
        
        # 连接的客户端列表
        clients_frame = ctk.CTkFrame(frame, corner_radius=10)
        clients_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)
        
        ctk.CTkLabel(clients_frame, text="已连接客户端", 
                     font=ctk.CTkFont(size=13, weight="bold")).pack(pady=10)
        
        self.clients_list = ctk.CTkTextbox(clients_frame, font=ctk.CTkFont(size=10))
        self.clients_list.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        self.clients_list.configure(state="disabled")
        
    def _create_monitor_tab(self):
        """系统监控标签页"""
        frame = self.tabview.tab("系统监控")
        
        # 统计信息
        stats_frame = ctk.CTkFrame(frame, corner_radius=10)
        stats_frame.pack(fill=tk.X, padx=15, pady=10)
        
        # 统计卡片
        for i, (label, attr) in enumerate([
            ("用户总数", "user_count"),
            ("活跃会话", "session_count"),
            ("暂停账户", "suspend_count"),
            ("今日认证", "auth_count")
        ]):
            card = ctk.CTkFrame(stats_frame, corner_radius=8)
            card.pack(side=tk.LEFT, padx=15, pady=15)
            ctk.CTkLabel(card, text=label, font=ctk.CTkFont(size=11)).pack(pady=(8, 3))
            lbl = ctk.CTkLabel(card, text="0", font=ctk.CTkFont(size=22, weight="bold"))
            lbl.pack(pady=(0, 8))
            setattr(self, attr, lbl)
        
        # 刷新按钮
        ctk.CTkButton(stats_frame, text="刷新统计", width=80,
                      command=self._refresh_stats).pack(side=tk.RIGHT, padx=15, pady=15)
        
        # 日志显示
        log_frame = ctk.CTkFrame(frame, corner_radius=10)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)
        
        ctk.CTkLabel(log_frame, text="系统日志", 
                     font=ctk.CTkFont(size=13, weight="bold")).pack(pady=10)
        
        self.log_text = ctk.CTkTextbox(log_frame, font=ctk.CTkFont(family="Consolas", size=9))
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        self.log_text.configure(state="disabled")
        
        # 日志控制
        log_ctrl = ctk.CTkFrame(log_frame, fg_color="transparent")
        log_ctrl.pack(fill=tk.X, padx=10, pady=5)
        
        ctk.CTkButton(log_ctrl, text="清空日志", width=80,
                      command=self._clear_log).pack(side=tk.LEFT, padx=5)
        
        self.auto_refresh = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(log_ctrl, text="自动刷新", variable=self.auto_refresh).pack(side=tk.RIGHT, padx=5)
        
    def _create_help_tab(self):
        """帮助文档标签页"""
        frame = self.tabview.tab("帮助文档")
        
        help_text = ctk.CTkTextbox(frame, font=ctk.CTkFont(size=11))
        help_text.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        help_content = """
╔══════════════════════════════════════════════════════════════════╗
║          一石二鸟双因子身份认证系统 - 使用指南                      ║
╠══════════════════════════════════════════════════════════════════╣

【系统概述】
本系统基于论文 "Two Birds with One Stone" 方案设计，结合模糊验证器和蜜罐密码
机制，实现安全的双因子身份认证。

【运行模式】

1. 本地模式（默认）
   - 所有功能在一台机器上完成
   - 内置认证服务器
   - 适合开发测试和个人使用

2. 服务器模式
   - 作为独立认证服务器运行
   - 监听指定端口，接受客户端连接
   - 适合企业部署和多人使用

3. 客户端模式
   - 连接到远程认证服务器
   - 需要配置服务器地址和端口
   - 适合远程访问场景

【使用流程】

步骤1: 选择运行模式（顶部控制栏）

步骤2: 用户注册
   - 输入用户名（唯一标识）
   - 输入密码（至少8字符）
   - 输入高熵熵值（至少32字符，用于保护智能卡）
   - 点击"注册并激活智能卡"

步骤3: 用户登录
   - 输入用户名和密码
   - 点击"登录认证"
   - 系统执行四阶段认证协议
   - 成功后获得会话密钥

【认证协议】

Phase 1: 客户端发送登录请求
         包含: CID_i, N_i', A_i^fuzzy, Y_i, U_i

Phase 2: 服务器验证并发送挑战
         包含: N_s, Y_s, 验证结果

Phase 3: 客户端处理挑战并发送确认
         包含: 确认值, 会话密钥计算

Phase 4: 服务器最终验证
         双向认证完成，建立安全会话

【安全特性】

✓ 模糊验证器 - 允许密码输入时的小错误
✓ 蜜罐密码 - 检测智能卡丢失后的攻击
✓ 双向认证 - 客户端和服务器互相验证
✓ 前向保密 - 会话密钥独立于长期密钥
✓ 速率限制 - 防止暴力破解攻击
✓ 审计日志 - 记录所有关键操作

【账户管理】

- 查询账户状态
- 暂停/恢复账户
- 删除账户
- 导出智能卡数据

【服务器管理】

- 配置绑定地址和端口
- 设置安全参数 n_0 和 m_0
- 启动/停止/重启服务器
- 查看已连接客户端

【常见问题】

Q: 端口被占用怎么办？
A: 更换端口，或在服务器管理中修改端口配置

Q: 连接超时怎么办？
A: 检查服务器是否启动，防火墙是否允许端口

Q: 智能卡丢失怎么办？
A: 聦罐密码机制会检测攻击，建议重新注册

【技术支持】

项目基于学术论文实现，如有问题请参考：
- 论文: "Two Birds with One Stone"
- 代码: auth_system/ 目录下的各模块

╚══════════════════════════════════════════════════════════════════╝
"""
        help_text.insert("1.0", help_content)
        help_text.configure(state="disabled")
        
    def _setup_logging(self):
        """设置日志"""
        handler = LogHandler(self._append_log)
        handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
        logging.getLogger().addHandler(handler)
        
    def _append_log(self, msg: str):
        """添加日志"""
        def append():
            self.log_text.configure(state="normal")
            self.log_text.insert("end", msg + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        self.root.after(0, append)
        
    def _init_local_server(self):
        """初始化本地服务器"""
        self.server = AuthenticationServer(self.crypto, n_0=256, m_0=10)
        logger.info("本地认证服务器已初始化")
        
    def _on_mode_change(self):
        """切换运行模式"""
        mode = self.mode_var.get()
        self.running_mode = mode
        
        if mode == "local":
            self.status_label.configure(text="本地模式运行中")
            self.status_indicator.configure(text_color="green")
            self.action_btn.configure(text="启动服务器", state="disabled")
            self.quick_tip.configure(text="本地模式：注册/登录直接可用")
            self._init_local_server()
            self._update_auth_connection_status(False)
            
        elif mode == "server":
            self.status_label.configure(text="服务器模式 - 未启动")
            self.status_indicator.configure(text_color="orange")
            self.action_btn.configure(text="启动服务器", state="normal", fg_color="green")
            self.quick_tip.configure(text="点击启动服务器，等待客户端连接")
            self._update_auth_connection_status(False)
            
        elif mode == "client":
            self.status_label.configure(text="客户端模式 - 未连接")
            self.status_indicator.configure(text_color="red")
            self.action_btn.configure(text="连接服务器", state="normal", fg_color="blue")
            self.quick_tip.configure(text=f"连接服务器: {self.ctrl_addr.get()}:{self.ctrl_port.get()}")
            
        logger.info(f"切换到 {mode} 模式")
        
    def _on_action(self):
        """执行主操作"""
        if self.running_mode == "server":
            self._start_server()
        elif self.running_mode == "client":
            self._connect_server()
            
    def _start_server(self):
        """启动服务器"""
        if self.server_running:
            messagebox.showwarning("提示", "服务器已在运行")
            return
            
        try:
            addr = self.ctrl_addr.get()
            port = int(self.ctrl_port.get())
            n0 = int(self.n0_param.get()) if hasattr(self, 'n0_param') else 256
            m0 = int(self.m0_param.get()) if hasattr(self, 'm0_param') else 10
            
            # 创建服务器
            self.server = AuthenticationServer(self.crypto, n_0=n0, m_0=m0)
            
            # 启动TCP监听
            def run_server():
                try:
                    self.tcp_server = ChannelFactory.create_tcp_server_channel(addr, port)
                    self.server_running = True
                    
                    self.root.after(0, lambda: self.status_label.configure(text=f"服务器运行中 - {addr}:{port}"))
                    self.root.after(0, lambda: self.status_indicator.configure(text_color="green"))
                    self.root.after(0, lambda: self.server_status.configure(text=f"监听 {addr}:{port}"))
                    
                    logger.info(f"服务器启动成功: {addr}:{port}")
                    
                    while self.server_running:
                        try:
                            client = self.tcp_server.accept()
                            if client and self.server_running:
                                threading.Thread(target=self._handle_client, 
                                                args=(client,), daemon=True).start()
                        except:
                            break
                            
                except Exception as e:
                    logger.error(f"服务器启动失败: {str(e)}")
                    self.root.after(0, lambda: messagebox.showerror("错误", f"启动失败: {str(e)}"))
                    
            threading.Thread(target=run_server, daemon=True).start()
            
        except Exception as e:
            messagebox.showerror("错误", f"配置错误: {str(e)}")
            
    def _stop_server(self):
        """停止服务器"""
        self.server_running = False
        if self.tcp_server:
            self.tcp_server.close()
            
        self.status_label.configure(text="服务器已停止")
        self.status_indicator.configure(text_color="red")
        self.server_status.configure(text="已停止")
        logger.info("服务器已停止")
        
    def _restart_server(self):
        """重启服务器"""
        self._stop_server()
        time.sleep(0.5)
        self._start_server()
        
    def _connect_server(self):
        """连接远程服务器"""
        if self.client_connected:
            self._disconnect_server()
            return
            
        try:
            addr = self.ctrl_addr.get()
            port = int(self.ctrl_port.get())
            
            def connect():
                try:
                    self.client_channel = ChannelFactory.create_tcp_client_channel(addr, port)
                    if self.client_channel.is_connected():
                        self.client_protocol = AuthenticationProtocol(self.client_channel, self.crypto)
                        self.client_connected = True
                        
                        server_info = f"{addr}:{port}"
                        
                        self.root.after(0, lambda: self.status_label.configure(text=f"已连接 - {server_info}"))
                        self.root.after(0, lambda: self.status_indicator.configure(text_color="green"))
                        self.root.after(0, lambda: self.action_btn.configure(text="断开连接"))
                        
                        # 更新认证页面状态
                        self.root.after(0, lambda: self._update_auth_connection_status(True, server_info))
                        self.root.after(0, lambda: self._add_operation_log(f"成功连接到服务器 {server_info}"))
                        
                        logger.info(f"成功连接到服务器: {server_info}")
                    else:
                        self.root.after(0, lambda: messagebox.showerror("错误", "连接失败"))
                        
                except Exception as e:
                    self.root.after(0, lambda: messagebox.showerror("错误", f"连接失败: {str(e)}"))
                    
            threading.Thread(target=connect, daemon=True).start()
            
        except Exception as e:
            messagebox.showerror("错误", f"配置错误: {str(e)}")
            
    def _disconnect_server(self):
        """断开连接"""
        if self.client_channel:
            self.client_channel.close()
            
        self.client_connected = False
        self.status_label.configure(text="客户端模式 - 未连接")
        self.status_indicator.configure(text_color="red")
        self._update_auth_connection_status(False)
        self.action_btn.configure(text="连接服务器")
        logger.info("已断开服务器连接")
        
    def _handle_client(self, client_channel):
        """处理客户端连接 - 支持注册和登录"""
        addr = client_channel.name
        logger.info(f"新客户端连接: {addr}")
        
        self._update_clients_list(f"[{datetime.now().strftime('%H:%M:%S')}] {addr} 已连接\n")
        
        try:
            protocol = AuthenticationProtocol(client_channel, self.crypto)
            
            # 循环处理多个请求
            while client_channel.is_connected():
                # 检查是否有消息可接收（非阻塞）
                try:
                    client_channel._socket.settimeout(1.0)
                    data = client_channel._socket.recv(1)
                    if not data:
                        break
                    # 放回数据
                    client_channel._socket.settimeout(30.0)
                    
                    # 尝试接收完整消息
                    import json
                    full_data = data + client_channel._socket.recv(client_channel._buffer_size)
                    if b'|||ENDMSG|||' in full_data:
                        msg_dict = json.loads(full_data.split(b'|||ENDMSG|||')[0].decode('utf-8'))
                        msg_type = msg_dict.get('message_type', '')
                        
                        if msg_type == 'REGISTRATION_REQUEST':
                            # 处理注册请求
                            registration_data = msg_dict.get('payload', {})
                            username = registration_data.get('username')
                            h0_b_pw = int(registration_data.get('h0_b_pw', '0'), 16)
                            timestamp = registration_data.get('timestamp')
                            
                            logger.info(f"收到注册请求: {username}")
                            
                            # 创建智能卡
                            card = self.server.register_user(username, h0_b_pw, timestamp)
                            
                            # 直接从注册过程获取参数（卡片未激活，不能调用 read_public_parameters）
                            # 从用户数据库获取注册时生成的参数
                            user_rec = self.server._user_db.get(username)
                            if user_rec:
                                n_i = user_rec.k_i ^ h0_b_pw  # N_i = K_i ^ H0(b||PW)
                                a_i = user_rec.a_i  # 物理因子，从用户记录获取
                                h0_id = self.crypto.H0_to_int(username.encode())
                                fuzzy_idx = (h0_id ^ h0_b_pw) % self.server._n_0
                                a_i_fuzzy = self.crypto.H0_to_int(fuzzy_idx.to_bytes(32, byteorder='big'))
                                
                                # 准备交付给卡片的混淆值
                                mask_a_i = a_i_fuzzy ^ a_i
                                
                                # 准备响应数据
                                response_data = {
                                    'success': True,
                                    'n_i': format(n_i, 'x'),
                                    'a_i_fuzzy': a_i_fuzzy,
                                    'mask_a_i': format(mask_a_i, 'x'),
                                    'y_server': format(self.server._y, 'x'),
                                    'n_0': self.server._n_0,
                                    'y_i_list': [],
                                    'v_list': []
                                }
                            else:
                                response_data = {'success': False}
                            
                            protocol.server_send_registration_response(True, response_data)
                            logger.info(f"注册成功: {username}")
                            
                        elif msg_type == 'LOGIN_REQUEST':
                            # 处理登录请求
                            payload = msg_dict.get('payload', {})
                            
                            # 使用正确的类型创建登录包
                            from auth_system.data.types import LoginRequestPacket
                            
                            # 处理可能的类型转换问题
                            c_1_val = payload.get('c_1', 0)
                            cid_i_val = payload.get('cid_i', '')
                            cak_i_val = payload.get('cak_i', '')
                            m_i_val = payload.get('m_i', '')
                            
                            # c_1 应该是 int 类型
                            if isinstance(c_1_val, str):
                                c_1_val = int(c_1_val, 16)
                            elif not isinstance(c_1_val, int):
                                c_1_val = 0
                            
                            # cid_i 应该是 bytes 类型
                            if isinstance(cid_i_val, str):
                                cid_i_val = bytes.fromhex(cid_i_val)
                            elif not isinstance(cid_i_val, bytes):
                                cid_i_val = b''
                            
                            # cak_i 应该是 bytes 类型
                            if isinstance(cak_i_val, str):
                                cak_i_val = bytes.fromhex(cak_i_val)
                            elif not isinstance(cak_i_val, bytes):
                                cak_i_val = b''
                            
                            login_packet = LoginRequestPacket(
                                c_1=c_1_val,
                                cid_i=cid_i_val,
                                cak_i=cak_i_val,
                                m_i=m_i_val
                            )
                            
                            logger.info(f"收到登录请求: {login_packet.cid_i}")
                            
                            # 处理登录
                            challenge = self.server.process_login(login_packet)
                            protocol.server_send_challenge(challenge)
                            
                            # 接收确认
                            confirmation = protocol.server_receive_confirmation()
                            if confirmation:
                                session_key = self.server.finalize_verification(confirmation)
                                protocol.server_send_verification_result(True, session_key)
                                logger.info(f"认证成功: {login_packet.cid_i}")
                                
                except TimeoutError:
                    continue
                except Exception as e:
                    logger.error(f"处理消息错误: {str(e)}")
                    break
                    
        except Exception as e:
            logger.error(f"处理客户端错误: {str(e)}")
            
        finally:
            client_channel.close()
            self._update_clients_list(f"[{datetime.now().strftime('%H:%M:%S')}] {addr} 已断开\n")
            
    def _update_clients_list(self, msg: str):
        """更新客户端列表"""
        def update():
            self.clients_list.configure(state="normal")
            self.clients_list.insert("end", msg)
            self.clients_list.see("end")
            self.clients_list.configure(state="disabled")
        self.root.after(0, update)
        
    def _on_register(self):
        """用户注册 - 支持本地和远程模式"""
        username = self.reg_username.get().strip()
        password = self.reg_password.get()
        confirm = self.reg_confirm.get()
        entropy = self.reg_entropy.get()
        
        # 验证
        if not username:
            self.reg_status.configure(text="请输入用户名", text_color="red")
            return
        if len(password) < 8:
            self.reg_status.configure(text="密码至少8字符", text_color="red")
            return
        if password != confirm:
            self.reg_status.configure(text="密码不一致", text_color="red")
            return
        if len(entropy) < 32:
            self.reg_status.configure(text="熵值至少32字符", text_color="red")
            return
            
        def register():
            try:
                self.reg_status.configure(text="正在注册...", text_color="orange")
                
                h0_b_pw = self.crypto.H0_to_int(entropy.encode() + password.encode())
                t_reg = int(time.time())
                
                if self.running_mode == "client" and self.client_connected:
                    # 客户端模式：远程注册
                    logger.info(f"[客户端模式] 向远程服务器注册用户: {username}")
                    
                    # 通过协议发送注册请求
                    registration_result = self.client_protocol.client_send_registration(
                        username, h0_b_pw, t_reg, entropy
                    )
                    
                    if registration_result and registration_result.get('success'):
                        # 创建本地智能卡副本（使用正确的参数格式）
                        n_i = int(registration_result['n_i'], 16)
                        a_i_fuzzy = registration_result['a_i_fuzzy']
                        mask_a_i = int(registration_result['mask_a_i'], 16)  # 从服务器获取
                        y_server = int(registration_result['y_server'], 16)
                        n_0 = registration_result.get('n_0', 256)
                        
                        card = SmartCard(
                            n_i=n_i,
                            a_i_fuzzy=a_i_fuzzy,
                            mask_a_i=mask_a_i,
                            y_server=y_server,
                            n_0=n_0,
                            crypto_engine=self.crypto
                        )
                        card.activate_card(entropy)
                        
                        self.local_cards[username] = card
                        self.current_card = card
                        self.current_username = username
                        
                        # 获取卡片公共参数
                        public_params = card.read_public_parameters()
                        
                        card_info = f"""智能卡已激活 (远程注册)
用户: {username}
N_i: {format(public_params['N_i'], 'x')[:32]}...
A_i^fuzzy: {public_params['A_i']}
Y_server: {format(public_params['y'], 'x')[:32]}...
参数: n_0={public_params['n_0']}"""
                        
                        self.root.after(0, lambda: self._update_card_info(card_info))
                        self.root.after(0, lambda: self.reg_status.configure(text="远程注册成功", text_color="green"))
                        self.root.after(0, lambda: self._add_operation_log(f"远程注册成功: {username}"))
                        logger.info(f"远程注册成功: {username}")
                    else:
                        self.root.after(0, lambda: self.reg_status.configure(text="远程注册失败", text_color="red"))
                        self.root.after(0, lambda: self._add_operation_log("远程注册失败"))
                        
                else:
                    # 本地模式或服务器模式：本地注册
                    card = self.server.register_user(username, h0_b_pw, t_reg)
                    card.activate_card(entropy)
                    
                    self.local_cards[username] = card
                    self.current_card = card
                    self.current_username = username
                    
                    # 获取卡片公共参数
                    public_params = card.read_public_parameters()
                    
                    card_info = f"""智能卡已激活
用户: {username}
N_i: {format(public_params['N_i'], 'x')[:32]}...
A_i^fuzzy: {public_params['A_i']}
Y_server: {format(public_params['y'], 'x')[:32]}...
参数: n_0={public_params['n_0']}"""
                    
                    self.root.after(0, lambda: self._update_card_info(card_info))
                    self.root.after(0, lambda: self.reg_status.configure(text="注册成功", text_color="green"))
                    self.root.after(0, lambda: self._add_operation_log(f"注册成功: {username}"))
                    logger.info(f"用户注册成功: {username}")
                
                # 清空输入
                self.root.after(0, lambda: self.reg_username.delete(0, "end"))
                self.root.after(0, lambda: self.reg_password.delete(0, "end"))
                self.root.after(0, lambda: self.reg_confirm.delete(0, "end"))
                self.root.after(0, lambda: self.reg_entropy.delete(0, "end"))
                
            except Exception as e:
                self.root.after(0, lambda: self.reg_status.configure(text=f"注册失败: {str(e)}", text_color="red"))
                logger.error(f"注册失败: {str(e)}")
                
        threading.Thread(target=register, daemon=True).start()
        
    def _update_card_info(self, text: str):
        """更新智能卡信息"""
        self.card_info.configure(state="normal")
        self.card_info.delete("1.0", "end")
        self.card_info.insert("1.0", text)
        self.card_info.configure(state="disabled")
        
    def _on_login(self):
        """用户登录 - 支持本地和远程模式"""
        username = self.login_username.get().strip()
        password = self.login_password.get()
        
        if not username or not password:
            self.login_status.configure(text="请输入用户名和密码", text_color="red")
            return
            
        if not self.current_card:
            # 检查是否有本地卡片
            if username in self.local_cards:
                self.current_card = self.local_cards[username]
            else:
                self.login_status.configure(text="请先注册用户", text_color="red")
                return
                
        def login():
            try:
                self.login_status.configure(text="正在认证...", text_color="orange")
                
                if self.running_mode == "client" and self.client_connected:
                    # 客户端模式：远程认证
                    logger.info(f"[客户端模式] 向远程服务器发起认证: {username}")
                    
                    # 生成登录请求
                    login_packet, u_client = self.current_card.generate_login_request(username, password)
                    
                    # Phase 1: 发送登录请求
                    self.client_protocol.client_send_login_request(login_packet)
                    logger.info("[客户端] Phase 1: 登录请求已发送")
                    
                    # Phase 2: 接收服务器挑战
                    challenge = self.client_protocol.client_receive_challenge()
                    if not challenge:
                        raise Exception("接收挑战超时")
                    logger.info("[客户端] Phase 2: 已接收挑战")
                    
                    # Phase 3: 处理挑战并发送确认
                    confirmation, client_key = self.current_card.process_challenge(
                        challenge, u_client, username, password
                    )
                    self.client_protocol.client_send_confirmation(confirmation)
                    logger.info("[客户端] Phase 3: 确认已发送")
                    
                    # Phase 4: 接收最终验证结果
                    result = self.client_protocol.client_receive_verification_result()
                    if result and result['success']:
                        server_key_hex = result['session_key']
                        # 将十六进制字符串转换为 bytes
                        server_key = bytes.fromhex(server_key_hex) if isinstance(server_key_hex, str) else server_key_hex
                        key_match = client_key == server_key
                        self.session_key = client_key
                        
                        auth_result = f"""╔════════════════════════════╗
║      远程认证成功           ║
╠════════════════════════════╣
用户: {username}
时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
服务器: {self.ctrl_addr.get()}:{self.ctrl_port.get()}
会话密钥: {server_key.hex()[:32]}...
密钥一致: {'✓ 是' if key_match else '✗ 否'}
╚════════════════════════════╝"""
                        
                        self.root.after(0, lambda: self._update_login_result(auth_result))
                        self.root.after(0, lambda: self.login_status.configure(text="远程登录成功", text_color="green"))
                        self.root.after(0, lambda: self._add_operation_log(f"远程认证成功: {username}"))
                        logger.info(f"远程认证成功: {username}")
                    else:
                        self.root.after(0, lambda: self._add_operation_log("远程认证失败: 服务器验证失败"))
                        raise Exception("服务器验证失败")
                        
                else:
                    # 本地模式或服务器模式：本地认证
                    # 生成登录请求
                    login_packet, u_client = self.current_card.generate_login_request(username, password)
                    
                    # 服务器处理
                    challenge = self.server.process_login(login_packet)
                    
                    # 客户端处理挑战
                    confirmation, client_key = self.current_card.process_challenge(
                        challenge, u_client, username, password
                    )
                    
                    # 服务器最终验证
                    server_key = self.server.finalize_verification(confirmation)
                    
                    # 验证密钥一致性
                    key_match = client_key == server_key
                    self.session_key = client_key
                    
                    auth_result = f"""╔════════════════════════════╗
║      认证成功              ║
╠════════════════════════════╣
用户: {username}
时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
会话密钥: {server_key.hex()[:32]}...
密钥一致: {'✓ 是' if key_match else '✗ 否'}
╚════════════════════════════╝"""
                    
                    self.root.after(0, lambda: self._update_login_result(auth_result))
                    self.root.after(0, lambda: self.login_status.configure(text="登录成功", text_color="green"))
                    self.root.after(0, lambda: self._add_operation_log(f"认证成功: {username}"))
                    logger.info(f"用户登录成功: {username}")
                
            except Exception as e:
                self.root.after(0, lambda: self._add_operation_log(f"认证失败: {username} - {str(e)}"))
                auth_result = f"""╔════════════════════════════╗
║      认证失败              ║
╠════════════════════════════╣
错误: {str(e)}
╚════════════════════════════╝"""
                
                self.root.after(0, lambda: self._update_login_result(auth_result))
                self.root.after(0, lambda: self.login_status.configure(text="登录失败", text_color="red"))
                logger.error(f"登录失败: {str(e)}")
                
                # 登录失败后重新连接到服务器（连接可能已被服务器关闭）
                if self.running_mode == "client":
                    self.root.after(0, lambda: self._reconnect_after_failure())
                
        threading.Thread(target=login, daemon=True).start()
        
    def _update_login_result(self, text: str):
        """更新登录结果"""
        self.login_result.configure(state="normal")
        self.login_result.delete("1.0", "end")
        self.login_result.insert("1.0", text)
        self.login_result.configure(state="disabled")
        
    def _verify_session(self):
        """验证会话密钥"""
        if self.session_key:
            messagebox.showinfo("会话密钥", f"当前会话密钥:\n{self.session_key.hex()}")
        else:
            messagebox.showwarning("提示", "无活跃会话")
            
    def _clear_session(self):
        """清除会话"""
        self.session_key = None
        self.login_result.configure(state="normal")
        self.login_result.delete("1.0", "end")
        self.login_result.configure(state="disabled")
        self.login_status.configure(text="会话已清除")
        self._add_operation_log("会话已清除")
        logger.info("会话已清除")
        
    def _quick_connect(self):
        """快速连接/断开服务器"""
        if self.running_mode != "client":
            # 切换到客户端模式
            self.mode_var.set("client")
            self._on_mode_change()
            
        if self.client_connected:
            self._disconnect_server()
            self.auth_conn_status.configure(text_color="red")
            self.auth_conn_text.configure(text="客户端模式 - 未连接")
            self.quick_connect_btn.configure(text="连接服务器")
            self._add_operation_log("已断开服务器连接")
        else:
            self._connect_server()
            # 连接状态会在连接完成后更新
            
    def _reconnect_after_failure(self):
        """登录失败后重新连接到服务器"""
        if self.client_connected:
            # 先断开连接
            self._disconnect_server()
        
        # 延迟1秒后重新连接
        import time
        time.sleep(1)
        
        # 重新连接
        if self.running_mode == "client":
            self._connect_server()
            
    def _add_operation_log(self, message: str):
        """添加操作日志"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_entry = f"[{timestamp}] {message}\n"
        
        self.operation_log.configure(state="normal")
        self.operation_log.insert("end", log_entry)
        self.operation_log.see("end")
        self.operation_log.configure(state="disabled")
        
    def _update_auth_connection_status(self, connected: bool, server_info: str = ""):
        """更新认证页面的连接状态"""
        if connected:
            self.auth_conn_status.configure(text_color="green")
            self.auth_conn_text.configure(text=f"已连接到 {server_info}")
            self.quick_connect_btn.configure(text="断开连接")
        else:
            if self.running_mode == "client":
                self.auth_conn_status.configure(text_color="red")
                self.auth_conn_text.configure(text="客户端模式 - 未连接")
            else:
                self.auth_conn_status.configure(text_color="green")
                self.auth_conn_text.configure(text="本地模式 - 可注册/登录")
            self.quick_connect_btn.configure(text="连接服务器")
        
    def _query_account(self):
        """查询账户"""
        username = self.acc_username.get().strip()
        if not username:
            messagebox.showwarning("提示", "请输入用户名")
            return
            
        # 先查询本地数据库
        user = db_manager.get_user(username)
        
        # 调试信息
        debug_info = f"[调试] 模式: {self.running_mode}, 有server: {hasattr(self, 'server')}, server_running: {getattr(self, 'server_running', False)}, 本地卡片数: {len(self.local_cards)}"
        if hasattr(self, 'server'):
            debug_info += f", 服务器用户数: {len(self.server._user_db)}"
        logger.info(debug_info)
        
        # 如果本地数据库没有，检查本地智能卡（客户端模式）
        found_in_local_cards = False
        if not user and username in self.local_cards:
            found_in_local_cards = True
            card = self.local_cards[username]
            public_params = card.read_public_parameters()
            info = f"""账户信息 (本地智能卡)
─────────────────────
用户名: {username}
N_i: {format(public_params['N_i'], 'x')[:32]}...
A_i^fuzzy: {public_params['A_i']}
状态: 已注册
来源: {'远程注册' if self.running_mode == 'client' else '本地注册'}"""
            user = {"found": True}  # 标记为找到
        
        # 如果本地没有，尝试查询服务器数据库（服务器模式）
        found_in_server = False
        if not user and self.running_mode == "server" and hasattr(self, 'server'):
            server_user = self.server._user_db.get(username)
            if server_user:
                found_in_server = True
                # 从服务器用户记录构造信息（使用属性访问）
                t_reg = server_user.t_reg if server_user.t_reg else 0
                info = f"""账户信息 (服务器)
─────────────────────
用户名: {username}
注册时间: {time.strftime('%Y-%m-%d %H:%M', time.localtime(t_reg))}
状态: {'已暂停' if server_user.suspended else '正常'}
蜜罐探测次数: {len(server_user.honey_list)}
来源: 远程注册"""
                user = {"found": True}  # 标记为找到
        
        if user and user.get('found'):
            pass  # info已设置
        elif user:
            info = f"""账户信息
─────────────────────
用户名: {user['username']}
注册时间: {time.strftime('%Y-%m-%d %H:%M', time.localtime(user['registered_at']))}
状态: {'已暂停' if user['suspended'] else '正常'}
失败尝试: {user['failed_attempts']}
蜜罐探测: {user['honeyword_count']}"""
        elif not found_in_server and not found_in_local_cards:
            # 显示所有服务器用户用于调试
            all_server_users = list(self.server._user_db.keys()) if hasattr(self, 'server') else []
            info = f"""用户不存在
─────────────────────
调试信息: {debug_info}
服务器所有用户: {all_server_users}"""
            
        self.acc_info.configure(state="normal")
        self.acc_info.delete("1.0", "end")
        self.acc_info.insert("1.0", info)
        self.acc_info.configure(state="disabled")
        
    def _list_accounts(self):
        """列出所有账户"""
        users = db_manager.get_recent_logs(100)
        info = "所有账户\n─────────────────────\n"
        
        for log in users[:20]:
            if log['event_type'] == 'USER_REGISTERED':
                info += f"{log['username']}\n"
        
        # 也显示服务器数据库中的用户
        if self.running_mode == "server" and hasattr(self, 'server'):
            server_users = list(self.server._user_db.keys())
            if server_users:
                info += "\n服务器账户:\n"
                for username in server_users:
                    info += f"{username} (远程)\n"
                
        self.acc_info.configure(state="normal")
        self.acc_info.delete("1.0", "end")
        self.acc_info.insert("1.0", info)
        self.acc_info.configure(state="disabled")
        
    def _suspend_account(self):
        """暂停账户"""
        username = self.acc_username.get().strip()
        if username:
            # 先尝试本地数据库
            db_manager.update_user(username, suspended=1)
            # 如果是服务器模式，也更新服务器数据库
            if self.running_mode == "server" and hasattr(self, 'server'):
                if username in self.server._user_db:
                    server_user = self.server._user_db[username]
                    server_user.suspended = True  # 使用属性赋值
            messagebox.showinfo("成功", f"账户 {username} 已暂停")
            self._query_account()
            
    def _unsuspend_account(self):
        """恢复账户"""
        username = self.acc_username.get().strip()
        if username:
            # 先尝试本地数据库
            db_manager.update_user(username, suspended=0)
            # 如果是服务器模式，也更新服务器数据库
            if self.running_mode == "server" and hasattr(self, 'server'):
                if username in self.server._user_db:
                    server_user = self.server._user_db[username]
                    server_user.suspended = False  # 使用属性赋值
            messagebox.showinfo("成功", f"账户 {username} 已恢复")
            self._query_account()
            
    def _delete_account(self):
        """删除账户"""
        username = self.acc_username.get().strip()
        if username:
            if messagebox.askyesno("确认", f"确定删除账户 {username}?"):
                # 删除本地数据库
                db_manager.delete_user(username)
                # 删除本地卡片
                if username in self.local_cards:
                    del self.local_cards[username]
                # 如果是服务器模式，也删除服务器数据库
                if self.running_mode == "server" and hasattr(self, 'server'):
                    if username in self.server._user_db:
                        del self.server._user_db[username]
                messagebox.showinfo("成功", f"账户 {username} 已删除")
                
    def _export_card(self):
        """导出智能卡"""
        username = self.acc_username.get().strip()
        if username in self.local_cards:
            card = self.local_cards[username]
            public_params = card.read_public_parameters()
            info = f"""智能卡数据
─────────────────────
用户: {username}
N_i: {format(public_params['N_i'], 'x')}
A_i^fuzzy: {public_params['A_i']}
Y_server: {format(public_params['y'], 'x')}
n_0: {public_params['n_0']}"""
            messagebox.showinfo("智能卡数据", info)
        else:
            messagebox.showwarning("提示", "未找到智能卡")
            
    def _refresh_stats(self):
        """刷新统计"""
        user_count = db_manager.get_user_count()
        suspended = db_manager.get_suspended_users()
        
        self.user_count.configure(text=str(user_count))
        self.suspend_count.configure(text=str(len(suspended)))
        
    def _clear_log(self):
        """清空日志"""
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")
        
    def run(self):
        """运行应用"""
        self._refresh_stats()
        self.root.mainloop()


def main():
    app = IntegratedAuthSystem()
    app.run()


if __name__ == '__main__':
    main()