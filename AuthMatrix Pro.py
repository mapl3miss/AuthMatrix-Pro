# -*- coding: utf-8 -*-
from burp import (IBurpExtender, IHttpListener, ITab, IMessageEditorController,
                  IParameter, IExtensionStateListener, IContextMenuFactory)
from java.awt import (BorderLayout, FlowLayout, GridBagLayout, GridBagConstraints,
                      Color, Font, Insets, GridLayout, Dimension)
from java.io import PrintWriter
from java.util.regex import Pattern
from javax.swing import (JScrollPane, JSplitPane, JTabbedPane, JTable, JPanel, JLabel,
                         JTextField, JTextArea, JButton, JCheckBox, SwingUtilities,
                         BorderFactory, Box, BoxLayout, JMenuItem, RowFilter)
from javax.swing.table import AbstractTableModel, DefaultTableCellRenderer, TableRowSorter
from javax.swing.event import DocumentListener
from java.util import ArrayList
from java.util.concurrent import (Executors, ThreadPoolExecutor, TimeUnit,
                                   LinkedBlockingQueue)
from threading import Lock
import difflib
import traceback
import base64
import json
import time

VERSION = "1.1.0"
NAME = "AuthMatrix Pro+"
SCANNER_TAG_KEY = "X-AuthMatrix-Scan"

_MAX_BODY_BYTES = 256 * 1024
_MAX_LOG_ENTRIES = 5000

_FONT = "SimSun"

DEFAULT_CREATE_PATH_KW = (
    "add,create,insert,register,save,upload,submit,publish,"
    "import,generate,signup,invite,store,record"
)
DEFAULT_UPDATE_PATH_KW = (
    "update,edit,modify,change,reset,rename,replace,toggle,switch,"
    "merge,move,transfer,upgrade,lock,unlock,approve,reject,"
    "patch,restore,configure,password,enable,disable,"
    "activate,deactivate,verify,ban,block,freeze,suspend"
)
DEFAULT_DELETE_PATH_KW = (
    "delete,remove,destroy,drop,clear,purge,revoke,"
    "cancel,withdraw,terminate,invalidate,"
    "logout,signout,unsubscribe"
)
DEFAULT_CREATE_RESP_KW = (
    u"已存在,重复,已注册,创建成功,添加成功,新增成功,注册成功,"
    u"保存成功,上传成功,提交成功,发布成功,"
    u"duplicate,already exist,conflict,"
    u"successfully created,successfully added,successfully saved"
)
DEFAULT_UPDATE_RESP_KW = (
    u"未改变,未变更,无变化,未修改,"
    u"修改成功,更新成功,编辑成功,保存成功,设置成功,重置成功,"
    u"unchanged,no change,not modified,"
    u"successfully updated,successfully modified,successfully saved"
)
DEFAULT_DELETE_RESP_KW = (
    u"不存在,未找到,找不到,已删除,已移除,"
    u"删除成功,移除成功,"
    u"not found,not exist,already deleted,already removed,"
    u"successfully deleted,successfully removed"
)

_JWT_DICT_RAW = (
    "secret,Secret,SECRET,s3cr3t,secr3t,sup3rs3cr3t,"
    "password,Password,PASSWORD,passw0rd,p@ssword,p@ssw0rd,pass,pass123,pass1234,passwd,"
    "123456,12345678,1234567890,123456789,1234,12345,123123,000000,111111,121212,"
    "654321,666666,888888,999999,112233,123321,0,1,"
    "admin,Admin,ADMIN,admin123,admin@123,admin1234,administrator,root,Root,ROOT,root123,"
    "test,Test,TEST,test123,test1234,testing,tester,testtest,"
    "qwerty,qwerty123,qwertyuiop,asdfgh,zxcvbn,1q2w3e4r,1q2w3e,"
    "abc123,abc1234,abcabc,abcdef,aaaaaa,aaa,aa,"
    "key,Key,KEY,mykey,my-key,my_key,myKey,privatekey,private-key,private_key,"
    "jwt,JWT,jwt_secret,jwt-secret,jwtSecret,jwtsecret,jwt_key,jwt-key,jwtKey,jwtkey,"
    "jwt_secret_key,jwt-secret-key,jwtSecretKey,jwt123,jwt_token,jwt-token,jwttoken,"
    "token,Token,TOKEN,token_secret,token-secret,tokenSecret,tokensecret,token123,"
    "auth,Auth,AUTH,auth_secret,auth-secret,authSecret,auth_key,auth-key,authKey,auth123,"
    "hmac,HMAC,hmac_secret,hmac-secret,hmac_key,hmac-key,hmacsecret,hmackey,"
    "api,API,apikey,api_key,api-key,apiKey,api_secret,api-secret,apiSecret,apisecret,"
    "app,APP,app_secret,app-secret,appSecret,appsecret,app_key,app-key,appKey,"
    "signing,signing_key,signing-key,signingKey,signingsecret,signing_secret,signing-secret,"
    "encrypt,encryption,encryption_key,encrypt_key,encryptionkey,"
    "mac,MAC,mac_key,mac-key,mackey,mac_secret,"
    "private,public,default,Default,DEFAULT,master,Master,"
    "server,server_secret,serversecret,server_key,serverkey,"
    "client,client_secret,client-secret,clientSecret,clientsecret,client_id,"
    "oauth,oauth_secret,oauth-secret,session,session_secret,session-secret,sessionSecret,"
    "cookie,cookie_secret,cookie-secret,cookieSecret,"
    "security,security_key,secure,securekey,secure_key,secure-key,"
    "HS256,HS384,HS512,RS256,hmacsha256,"
    "changeme,CHANGEME,changeit,change_me,change-me,changed,"
    "dev,DEV,development,staging,production,prod,debug,DEBUG,"
    "example,Example,sample,Sample,demo,Demo,temp,tmp,"
    "null,Null,NULL,none,None,true,True,false,False,undefined,empty,blank,"
    "iloveyou,trustno1,letmein,welcome,monkey,dragon,master,login,princess,"
    "football,shadow,sunshine,michael,charlie,donald,batman,access,hello,"
    "ninja,mustang,freedom,whatever,qazwsx,bailey,passpass,"
    "god,love,sex,money,power,happy,"
    "java,python,node,nodejs,ruby,php,golang,spring,express,flask,django,laravel,rails,"
    "dotnet,azure,aws,gcp,firebase,heroku,vercel,docker,kubernetes,redis,"
    "mysql,postgres,mongodb,oracle,sqlite,"
    "google,facebook,github,amazon,apple,microsoft,twitter,"
    "super_secret,super-secret,superSecret,supersecret,super_secret_key,"
    "my_secret,my-secret,mySecret,mysecret,my_secret_key,my-secret-key,mySecretKey,"
    "the_secret,thesecret,ThisIsASecretKey,ThisIsSecret,"
    "your_secret,yoursecret,secret_key,secret-key,secretKey,secretkey,"
    "secret123,secret1234,secret12345,"
    "password1,password12,password123,password1234,"
    "key123,key1234,keys,keysecret,keyboard,"
    "token_key,accesstoken,access_token,access-token,bearer,"
    "Authorization,authorization,authenticate,authentication,"
    "x-auth-token,X-Auth-Token,x-api-key,X-API-Key,"
    "abcdefghijklmnop,abcdefghijklmnopqrstuvwxyz,"
    "ABCDEFGHIJKLMNOP,ABCDEFGHIJKLMNOPQRSTUVWXYZ,"
    "0123456789,0123456789abcdef,9876543210,"
    "AllYourBaseAreBelongToUs,TheQuickBrownFoxJumpsOverTheLazyDog,"
    "Lorem,LoremIpsum,helloworld,hello_world,hello-world,HelloWorld,"
    "foobar,foo,bar,baz,foobarbaz,test_secret,test-secret,testSecret,"
    "root_secret,admin_secret,user_secret,app_secret_key,"
    "sso,sso_secret,sso-secret,ssoSecret,"
    "salt,pepper,hash,digest,sign,verify,"
    "base64,base64url,sha256,sha384,sha512,md5,hmacsha,"
    "project_secret,projectsecret,workspace,workspace_secret,"
    "config,config_secret,env,env_secret,dotenv,"
    "deploy,deploy_key,deploy_secret,ci,ci_secret,cd_secret,"
    "internal,internal_secret,service,service_secret,service-key,serviceKey,"
    "gateway,gateway_secret,proxy,proxy_secret,backend,backend_secret,"
    "frontend,web,web_secret,mobile,mobile_secret"
)
DEFAULT_JWT_DICT = _JWT_DICT_RAW.replace(",", "\n")

_PATH_BOUNDARY = frozenset('/-_.?&=')


# ====================================================================
#  Helper classes (must be defined before BurpExtender)
# ====================================================================

class EditableKVTableModel(AbstractTableModel):
    """Editable key-value table model for header / parameter configuration."""
    COLS = [u"Name", u"Value"]

    def __init__(self, initial=None):
        self._data = [list(r) for r in initial] if initial else []

    def getRowCount(self):
        return len(self._data)

    def getColumnCount(self):
        return 2

    def getColumnName(self, col):
        return self.COLS[col]

    def getValueAt(self, row, col):
        return self._data[row][col]

    def setValueAt(self, value, row, col):
        self._data[row][col] = value
        self.fireTableCellUpdated(row, col)

    def isCellEditable(self, row, col):
        return True

    def addRow(self, key="", value=""):
        self._data.append([key, value])
        r = len(self._data) - 1
        self.fireTableRowsInserted(r, r)

    def removeRow(self, row):
        if 0 <= row < len(self._data):
            del self._data[row]
            self.fireTableRowsDeleted(row, row)

    def getData(self):
        result = {}
        for r in self._data:
            k = r[0].strip() if r[0] else ""
            v = r[1].strip() if r[1] else ""
            if k:
                result[k] = v
        return result


class _ZebraRenderer(DefaultTableCellRenderer):
    """Alternating row background for better visual distinction."""
    _EVEN = Color(240, 244, 250)
    _ODD = Color.WHITE
    _GRID_FG = Color(60, 60, 60)

    def getTableCellRendererComponent(self, table, value, isSelected, hasFocus, row, col):
        c = super(_ZebraRenderer, self).getTableCellRendererComponent(
            table, value, isSelected, hasFocus, row, col)
        if isSelected:
            c.setBackground(Color(184, 207, 229))
            c.setForeground(Color(0, 0, 0))
        else:
            c.setBackground(self._EVEN if row % 2 == 0 else self._ODD)
            c.setForeground(self._GRID_FG)
        c.setFont(Font(_FONT, Font.PLAIN, 15))
        return c


class _DocHandler(DocumentListener):
    """Forwards any document change to a callback."""
    def __init__(self, fn):
        self._fn = fn

    def insertUpdate(self, e):
        self._fn()

    def removeUpdate(self, e):
        self._fn()

    def changedUpdate(self, e):
        self._fn()


class BurpExtender(IBurpExtender, IHttpListener, ITab, IMessageEditorController,
                   IExtensionStateListener, IContextMenuFactory):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._callbacks.setExtensionName(NAME)
        self._stdout = PrintWriter(callbacks.getStdout(), True)
        self._stderr = PrintWriter(callbacks.getStderr(), True)

        self._log = ArrayList()
        self._lock = Lock()
        self._current_request = None
        self._executor = ThreadPoolExecutor(
            8, 8, 60, TimeUnit.SECONDS,
            LinkedBlockingQueue(500),
            ThreadPoolExecutor.DiscardOldestPolicy())
        self._scanned_jwts = set()

        self._init_ui()
        self._callbacks.registerHttpListener(self)
        self._callbacks.registerExtensionStateListener(self)
        self._callbacks.registerContextMenuFactory(self)
        self._callbacks.addSuiteTab(self)
        self._stdout.println("AuthMatrix Pro+ v%s loaded." % VERSION)

    def extensionUnloaded(self):
        self._executor.shutdownNow()
        try:
            self._executor.awaitTermination(5, TimeUnit.SECONDS)
        except Exception:
            pass
        self._stdout.println("AuthMatrix Pro+ v%s unloaded." % VERSION)

    # ================================================================
    #  UI
    # ================================================================

    def _init_ui(self):
        self._main_panel = JTabbedPane()
        self._main_panel.setFont(Font(_FONT, Font.BOLD, 15))
        self._build_basic_config_tab()     # 0
        self._build_auth_config_tab()      # 1
        self._build_cud_config_tab()       # 2
        self._build_results_tab()          # 3
        self._build_jwt_tab()              # 4

    # ---------- Tab 0: Basic Config (general settings only) ----------

    def _build_basic_config_tab(self):
        panel = JPanel(BorderLayout())
        inner = JPanel(GridBagLayout())
        c = GridBagConstraints()
        c.fill = GridBagConstraints.HORIZONTAL
        c.insets = Insets(6, 14, 6, 14)
        c.anchor = GridBagConstraints.NORTHWEST

        c.gridy = 0; c.gridx = 0; c.gridwidth = 1
        self._chk_enable = JCheckBox(u"  激活插件 (Enable)  ", False)
        self._chk_enable.setFont(Font(_FONT, Font.BOLD, 17))
        inner.add(self._chk_enable, c)

        c.gridx = 1
        panel_sim = JPanel(FlowLayout(FlowLayout.RIGHT))
        lbl_sim = JLabel(u"相似度阈值(Body)%: ")
        lbl_sim.setFont(Font(_FONT, Font.PLAIN, 15))
        panel_sim.add(lbl_sim)
        self._txt_similarity = JTextField("80", 5)
        self._txt_similarity.setFont(Font(_FONT, Font.PLAIN, 15))
        panel_sim.add(self._txt_similarity)
        inner.add(panel_sim, c)

        c.gridy = 1; c.gridx = 0; c.gridwidth = 2
        top_filter = JPanel(GridLayout(1, 2, 10, 0))
        method_panel = JPanel(FlowLayout(FlowLayout.LEFT))
        method_panel.setBorder(BorderFactory.createTitledBorder(u" HTTP 方法过滤 "))
        self._methods = {
            "GET": JCheckBox("GET", True), "POST": JCheckBox("POST", True),
            "PUT": JCheckBox("PUT", False), "DELETE": JCheckBox("DELETE", False),
            "PATCH": JCheckBox("PATCH", False),
        }
        for m in ["GET", "POST", "PUT", "DELETE", "PATCH"]:
            self._methods[m].setFont(Font(_FONT, Font.PLAIN, 15))
            method_panel.add(self._methods[m])
        top_filter.add(method_panel)
        neg_panel = JPanel(BorderLayout())
        neg_panel.setBorder(BorderFactory.createTitledBorder(u" 响应排除关键字 (仅影响[查]检测) "))
        self._txt_neg_keys = JTextField("error, denied, forbidden, login, invalid, unauthorized, captcha", 30)
        self._txt_neg_keys.setFont(Font(_FONT, Font.PLAIN, 15))
        neg_panel.add(self._txt_neg_keys)
        top_filter.add(neg_panel)
        inner.add(top_filter, c)

        c.gridy = 2
        fp = JPanel(GridLayout(2, 3, 8, 4))
        fp.setBorder(BorderFactory.createEmptyBorder(6, 0, 6, 0))
        for lbl_text in [u"  域名 Host (每行一个, * = 全部):",
                         u"  白名单路径 (逗号分隔, 留空=全部):",
                         u"  黑名单路径 (逗号分隔, 匹配则跳过):"]:
            lbl = JLabel(lbl_text)
            lbl.setFont(Font(_FONT, Font.PLAIN, 15))
            fp.add(lbl)
        self._txt_hosts = JTextArea("*", 3, 10)
        self._txt_path_white = JTextArea("", 3, 10)
        self._txt_path_black = JTextArea(".js,.css,.png,.jpg,.gif,.ico,.svg,.woff,.ttf,.woff2,.map", 3, 10)
        for ta in [self._txt_hosts, self._txt_path_white, self._txt_path_black]:
            ta.setLineWrap(True)
            ta.setFont(Font(_FONT, Font.PLAIN, 15))
            fp.add(JScrollPane(ta))
        inner.add(fp, c)

        c.gridy = 3; c.weighty = 1.0
        tip = JLabel(u"  身份凭据请前往 [身份配置] Tab 配置; 增删改检测请前往 [增删改配置] Tab 配置")
        tip.setFont(Font(_FONT, Font.PLAIN, 14))
        tip.setForeground(Color(150, 150, 150))
        inner.add(tip, c)

        panel.add(JScrollPane(inner), BorderLayout.CENTER)
        self._main_panel.addTab(u"基础配置", panel)

    # ---------- Tab 1: Auth Config (sub-tabbed per auth type) ----------

    def _build_auth_config_tab(self):
        auth_tabs = JTabbedPane()
        auth_tabs.setFont(Font(_FONT, Font.BOLD, 15))

        self._chk_unauth_active, self._unauth_h_model, self._unauth_p_model = \
            self._build_auth_subtab(
                auth_tabs, u"未授权检测", True, Color(0, 102, 204),
                [],
                [["csrf_token", "guest_token"]])

        self._chk_horiz_active, self._horiz_h_model, self._horiz_p_model = \
            self._build_auth_subtab(
                auth_tabs, u"水平越权", True, Color(204, 102, 0),
                [["Cookie", "session=user_b"]],
                [])

        self._chk_vert_active, self._vert_h_model, self._vert_p_model = \
            self._build_auth_subtab(
                auth_tabs, u"垂直越权", True, Color(142, 68, 173),
                [["Cookie", "session=low_priv_user"]],
                [])

        self._main_panel.addTab(u"身份配置", auth_tabs)

    def _build_auth_subtab(self, parent_tabs, title, enabled, color,
                           init_headers, init_params):
        panel = JPanel(BorderLayout(0, 10))
        panel.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14))

        chk = JCheckBox(u"  启用%s  " % title, enabled)
        chk.setFont(Font(_FONT, Font.BOLD, 17))
        chk.setForeground(color)
        top = JPanel(FlowLayout(FlowLayout.LEFT))
        top.add(chk)
        panel.add(top, BorderLayout.NORTH)

        body = JPanel(GridLayout(1, 2, 18, 0))
        h_model = EditableKVTableModel(init_headers)
        body.add(self._make_kv_panel(u"请求头 (Header)", h_model))
        p_model = EditableKVTableModel(init_params)
        body.add(self._make_kv_panel(u"请求参数 (GET/POST 均替换)", p_model))
        panel.add(body, BorderLayout.CENTER)

        hint = JLabel(u"  请求头示例: Name=Cookie  Value=session=xxx  |  "
                      u"请求参数示例: Name=csrf_token  Value=guest_value")
        hint.setFont(Font(_FONT, Font.PLAIN, 13))
        hint.setForeground(Color(160, 160, 160))
        panel.add(hint, BorderLayout.SOUTH)

        parent_tabs.addTab(u" %s " % title, panel)
        return chk, h_model, p_model

    def _make_kv_panel(self, title, model):
        panel = JPanel(BorderLayout(0, 4))
        panel.setBorder(BorderFactory.createTitledBorder(u" %s " % title))

        table = JTable(model)
        table.setFont(Font(_FONT, Font.PLAIN, 15))
        table.setRowHeight(28)
        table.setShowGrid(True)
        table.setGridColor(Color(210, 215, 220))
        table.setIntercellSpacing(Dimension(6, 4))
        table.getTableHeader().setFont(Font(_FONT, Font.BOLD, 14))
        table.getTableHeader().setBackground(Color(225, 230, 238))
        zebra = _ZebraRenderer()
        table.getColumnModel().getColumn(0).setCellRenderer(zebra)
        table.getColumnModel().getColumn(1).setCellRenderer(zebra)
        table.getColumnModel().getColumn(0).setPreferredWidth(160)
        table.getColumnModel().getColumn(1).setPreferredWidth(360)
        scroll = JScrollPane(table)
        scroll.getViewport().setBackground(Color.WHITE)
        panel.add(scroll, BorderLayout.CENTER)

        btn_panel = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        btn_add = JButton(u" + 添加 ")
        btn_add.setFont(Font(_FONT, Font.PLAIN, 14))
        btn_add.addActionListener(
            lambda e, t=table, m=model: self._add_and_edit(t, m))
        btn_panel.add(btn_add)
        btn_del = JButton(u" - 删除选中 ")
        btn_del.setFont(Font(_FONT, Font.PLAIN, 14))
        btn_del.addActionListener(
            lambda e, t=table, m=model: self._remove_selected_rows(t, m))
        btn_panel.add(btn_del)
        panel.add(btn_panel, BorderLayout.SOUTH)
        return panel

    @staticmethod
    def _add_and_edit(table, model):
        if table.isEditing():
            table.getCellEditor().stopCellEditing()
        model.addRow()
        row = model.getRowCount() - 1
        table.setRowSelectionInterval(row, row)
        table.scrollRectToVisible(table.getCellRect(row, 0, True))
        table.editCellAt(row, 0)

    @staticmethod
    def _remove_selected_rows(table, model):
        if table.isEditing():
            table.getCellEditor().stopCellEditing()
        rows = sorted(table.getSelectedRows(), reverse=True)
        if not rows:
            return
        for r in rows:
            model.removeRow(r)
        remaining = model.getRowCount()
        if remaining > 0:
            new_sel = min(rows[-1], remaining - 1)
            table.setRowSelectionInterval(new_sel, new_sel)

    # ---------- Tab 2: CUD Config ----------

    def _build_cud_config_tab(self):
        panel = JPanel(BorderLayout())
        inner = JPanel()
        inner.setLayout(BoxLayout(inner, BoxLayout.Y_AXIS))

        tip = JLabel(u"  [说明] 增删改检测仅匹配URL路径最后一层目录中的关键词, "
                     u"与查(Read)检测互相独立, 同一条告警可同时携带多个标签。"
                     u"PUT/PATCH 方法自动归入[改], DELETE 方法自动归入[删]。")
        tip.setFont(Font(_FONT, Font.PLAIN, 15))
        tip.setForeground(Color(100, 100, 100))
        tip.setBorder(BorderFactory.createEmptyBorder(10, 10, 8, 10))
        tip_wrap = JPanel(BorderLayout())
        tip_wrap.add(tip, BorderLayout.WEST)
        tip_wrap.setMaximumSize(Dimension(32767, 50))
        inner.add(tip_wrap)

        self._chk_create_active, self._txt_create_path, self._txt_create_resp = \
            self._add_cud_section(inner, u"增 (Create)", True,
                                  DEFAULT_CREATE_PATH_KW, DEFAULT_CREATE_RESP_KW,
                                  Color(39, 174, 96))
        self._chk_update_active, self._txt_update_path, self._txt_update_resp = \
            self._add_cud_section(inner, u"改 (Update)", False,
                                  DEFAULT_UPDATE_PATH_KW, DEFAULT_UPDATE_RESP_KW,
                                  Color(211, 84, 0))
        self._chk_delete_active, self._txt_delete_path, self._txt_delete_resp = \
            self._add_cud_section(inner, u"删 (Delete)", False,
                                  DEFAULT_DELETE_PATH_KW, DEFAULT_DELETE_RESP_KW,
                                  Color(192, 57, 43))

        inner.add(Box.createVerticalGlue())
        panel.add(JScrollPane(inner), BorderLayout.CENTER)
        self._main_panel.addTab(u"增删改配置", panel)

    def _add_cud_section(self, parent, title, enabled, path_kw, resp_kw, color):
        section = JPanel(BorderLayout(0, 4))
        section.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createTitledBorder(
                BorderFactory.createLineBorder(color), u" %s " % title),
            BorderFactory.createEmptyBorder(4, 6, 6, 6)))

        chk = JCheckBox(u"  启用 %s 检测  " % title, enabled)
        chk.setForeground(color)
        chk.setFont(Font(_FONT, Font.BOLD, 17))
        section.add(chk, BorderLayout.NORTH)

        body = JPanel(GridLayout(1, 2, 10, 0))
        p1 = JPanel(BorderLayout())
        p1.setBorder(BorderFactory.createTitledBorder(u" 路径关键词 (逗号分隔, 命中则触发检测) "))
        txt_path = JTextArea(path_kw, 5, 50)
        txt_path.setLineWrap(True)
        txt_path.setFont(Font(_FONT, Font.PLAIN, 15))
        p1.add(JScrollPane(txt_path))
        body.add(p1)

        p2 = JPanel(BorderLayout())
        p2.setBorder(BorderFactory.createTitledBorder(u" 响应匹配关键词 (逗号分隔, 命中则判定疑似漏洞) "))
        txt_resp = JTextArea(resp_kw, 5, 50)
        txt_resp.setLineWrap(True)
        txt_resp.setFont(Font(_FONT, Font.PLAIN, 15))
        p2.add(JScrollPane(txt_resp))
        body.add(p2)

        section.add(body, BorderLayout.CENTER)
        section.setMaximumSize(Dimension(32767, 250))
        parent.add(section)
        parent.add(Box.createVerticalStrut(6))
        return chk, txt_path, txt_resp

    # ---------- Tab 3: Results (with sorting + search) ----------

    def _build_results_tab(self):
        rp = JPanel(BorderLayout())

        toolbar = JPanel(FlowLayout(FlowLayout.LEFT, 10, 4))
        self._lbl_count = JLabel(u" 共 0 条记录 / 0 条告警 ")
        self._lbl_count.setFont(Font(_FONT, Font.BOLD, 15))
        toolbar.add(self._lbl_count)
        btn_clear = JButton(u"清空结果")
        btn_clear.setFont(Font(_FONT, Font.PLAIN, 15))
        btn_clear.addActionListener(self._clear_results)
        toolbar.add(btn_clear)
        toolbar.add(Box.createHorizontalStrut(24))
        lbl_s = JLabel(u"搜索过滤:")
        lbl_s.setFont(Font(_FONT, Font.PLAIN, 15))
        toolbar.add(lbl_s)
        self._txt_search = JTextField("", 22)
        self._txt_search.setFont(Font(_FONT, Font.PLAIN, 15))
        self._txt_search.getDocument().addDocumentListener(_DocHandler(self._update_filter))
        toolbar.add(self._txt_search)
        btn_cs = JButton(u"清除")
        btn_cs.setFont(Font(_FONT, Font.PLAIN, 14))
        btn_cs.addActionListener(lambda e: self._txt_search.setText(""))
        toolbar.add(btn_cs)
        rp.add(toolbar, BorderLayout.NORTH)

        self._split_pane = JSplitPane(JSplitPane.VERTICAL_SPLIT)
        self._table_model = LogTableModel(self._log)
        self._sorter = TableRowSorter(self._table_model)
        self._table = JTable(self._table_model)
        self._table.setRowSorter(self._sorter)
        self._table.setFont(Font(_FONT, Font.PLAIN, 15))
        self._table.setRowHeight(26)
        self._table.getTableHeader().setFont(Font(_FONT, Font.BOLD, 15))
        self._table.getColumnModel().getColumn(4).setCellRenderer(CrudTagRenderer())
        self._table.getSelectionModel().addListSelectionListener(self._table_selection_changed)
        col_widths = [40, 55, 340, 160, 75, 50, 60, 50]
        for i, w in enumerate(col_widths):
            self._table.getColumnModel().getColumn(i).setPreferredWidth(w)
        self._split_pane.setLeftComponent(JScrollPane(self._table))

        self._request_viewer = self._callbacks.createMessageEditor(self, False)
        self._response_viewer = self._callbacks.createMessageEditor(self, False)
        detail_tabs = JTabbedPane()
        detail_tabs.setFont(Font(_FONT, Font.PLAIN, 15))
        detail_tabs.addTab(u"Request (重放)", self._request_viewer.getComponent())
        detail_tabs.addTab(u"Response (重放)", self._response_viewer.getComponent())
        self._split_pane.setRightComponent(detail_tabs)
        self._split_pane.setDividerLocation(300)
        rp.add(self._split_pane, BorderLayout.CENTER)
        self._main_panel.addTab(u"扫描结果", rp)

    def _update_filter(self):
        text = self._txt_search.getText().strip()
        if not text:
            self._sorter.setRowFilter(None)
        else:
            try:
                self._sorter.setRowFilter(
                    RowFilter.regexFilter("(?i)" + Pattern.quote(text)))
            except Exception:
                pass

    # ---------- Tab 4: JWT Tool (sub-tabbed) ----------

    def _build_jwt_tab(self):
        jwt_root = JPanel(BorderLayout())
        jwt_tabs = JTabbedPane()
        jwt_tabs.setFont(Font(_FONT, Font.BOLD, 15))
        self._build_jwt_codec_subtab(jwt_tabs)
        self._build_jwt_brute_subtab(jwt_tabs)
        self._build_jwt_scan_subtab(jwt_tabs)
        self._build_jwt_ts_subtab(jwt_tabs)
        jwt_root.add(jwt_tabs, BorderLayout.CENTER)
        self._main_panel.addTab(u"JWT工具", jwt_root)

    def _build_jwt_codec_subtab(self, parent_tabs):
        p = JPanel(BorderLayout(0, 6))
        p.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12))

        top = JPanel(BorderLayout(0, 4))
        top.setBorder(BorderFactory.createTitledBorder(u" JWT Token (粘贴完整 header.payload.signature) "))
        self._txt_jwt_input = JTextArea("", 5, 80)
        self._txt_jwt_input.setLineWrap(True)
        self._txt_jwt_input.setFont(Font(_FONT, Font.PLAIN, 15))
        top.add(JScrollPane(self._txt_jwt_input), BorderLayout.CENTER)
        btn_row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
        for label, handler in [
            (u"解码 Decode", lambda e: self._jwt_decode()),
            (u"编码 (保留签名)", lambda e: self._jwt_encode()),
            (u"编码 (清空签名)", lambda e: self._jwt_encode_no_sig()),
            (u"alg:none 攻击向量", lambda e: self._jwt_alg_none()),
        ]:
            b = JButton(label)
            b.setFont(Font(_FONT, Font.PLAIN, 15))
            b.addActionListener(handler)
            btn_row.add(b)
        top.add(btn_row, BorderLayout.SOUTH)
        p.add(top, BorderLayout.NORTH)

        mid = JPanel(GridLayout(1, 2, 10, 0))
        hp = JPanel(BorderLayout())
        hp.setBorder(BorderFactory.createTitledBorder(u" Header (JSON, 可编辑) "))
        self._txt_jwt_header = JTextArea("", 12, 35)
        self._txt_jwt_header.setLineWrap(True)
        self._txt_jwt_header.setFont(Font(_FONT, Font.PLAIN, 15))
        hp.add(JScrollPane(self._txt_jwt_header))
        mid.add(hp)
        pp = JPanel(BorderLayout())
        pp.setBorder(BorderFactory.createTitledBorder(u" Payload (JSON, 可编辑, 支持中文) "))
        self._txt_jwt_payload = JTextArea("", 12, 35)
        self._txt_jwt_payload.setLineWrap(True)
        self._txt_jwt_payload.setFont(Font(_FONT, Font.PLAIN, 15))
        pp.add(JScrollPane(self._txt_jwt_payload))
        mid.add(pp)
        p.add(mid, BorderLayout.CENTER)

        sig_p = JPanel(BorderLayout())
        sig_p.setBorder(BorderFactory.createTitledBorder(u" Signature (Base64URL) "))
        self._txt_jwt_sig = JTextField("", 80)
        self._txt_jwt_sig.setFont(Font(_FONT, Font.PLAIN, 15))
        sig_p.add(self._txt_jwt_sig)
        p.add(sig_p, BorderLayout.SOUTH)

        parent_tabs.addTab(u" 解码 / 编码 ", p)

    def _build_jwt_brute_subtab(self, parent_tabs):
        p = JPanel(BorderLayout(0, 8))
        p.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12))

        top = JPanel(BorderLayout(0, 4))
        info = JLabel(u"  仅支持对称算法 (HS256/HS384/HS512)。粘贴完整 JWT, 点击开始爆破。")
        info.setFont(Font(_FONT, Font.PLAIN, 15))
        info.setForeground(Color(100, 100, 100))
        top.add(info, BorderLayout.NORTH)
        self._txt_jwt_brute_token = JTextArea("", 3, 80)
        self._txt_jwt_brute_token.setLineWrap(True)
        self._txt_jwt_brute_token.setFont(Font(_FONT, Font.PLAIN, 15))
        ts = JScrollPane(self._txt_jwt_brute_token)
        ts.setBorder(BorderFactory.createTitledBorder(u" JWT Token "))
        top.add(ts, BorderLayout.CENTER)
        btn_brute = JButton(u"  开始爆破 Secret Key  ")
        btn_brute.setFont(Font(_FONT, Font.BOLD, 15))
        btn_brute.addActionListener(lambda e: self._jwt_brute_start())
        br = JPanel(FlowLayout(FlowLayout.LEFT))
        br.add(btn_brute)
        top.add(br, BorderLayout.SOUTH)
        p.add(top, BorderLayout.NORTH)

        mid = JPanel(GridLayout(1, 2, 10, 0))
        dict_p = JPanel(BorderLayout())
        dict_p.setBorder(BorderFactory.createTitledBorder(
            u" 密钥字典 (每行一个, 可自行添加, 默认约350条) "))
        self._txt_jwt_dict = JTextArea(DEFAULT_JWT_DICT, 18, 35)
        self._txt_jwt_dict.setFont(Font(_FONT, Font.PLAIN, 15))
        dict_p.add(JScrollPane(self._txt_jwt_dict))
        mid.add(dict_p)
        result_p = JPanel(BorderLayout())
        result_p.setBorder(BorderFactory.createTitledBorder(u" 爆破结果 "))
        self._txt_jwt_brute_result = JTextArea("", 18, 35)
        self._txt_jwt_brute_result.setEditable(False)
        self._txt_jwt_brute_result.setFont(Font(_FONT, Font.BOLD, 17))
        result_p.add(JScrollPane(self._txt_jwt_brute_result))
        mid.add(result_p)
        p.add(mid, BorderLayout.CENTER)

        parent_tabs.addTab(u" 密钥爆破 ", p)

    def _build_jwt_scan_subtab(self, parent_tabs):
        p = JPanel(BorderLayout())
        p.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20))
        body = JPanel()
        body.setLayout(BoxLayout(body, BoxLayout.Y_AXIS))

        info = JLabel(u"  JWT 被动扫描: 自动检测流量中的 JWT Token 并测试安全性")
        info.setFont(Font(_FONT, Font.BOLD, 17))
        body.add(info)
        body.add(Box.createVerticalStrut(6))
        info2 = JLabel(u"  (需要在 [基础配置] 中激活插件, 共享域名/路径过滤规则, 不受HTTP方法过滤)")
        info2.setFont(Font(_FONT, Font.PLAIN, 15))
        info2.setForeground(Color(100, 100, 100))
        body.add(info2)
        body.add(Box.createVerticalStrut(20))

        self._chk_jwt_alg_none_scan = JCheckBox(u"  启用 alg:none 被动扫描  ", True)
        self._chk_jwt_alg_none_scan.setFont(Font(_FONT, Font.BOLD, 17))
        self._chk_jwt_alg_none_scan.setForeground(Color(142, 68, 173))
        body.add(self._chk_jwt_alg_none_scan)
        body.add(Box.createVerticalStrut(6))
        d1 = JLabel(u"  自动识别请求中的 JWT, 将 alg 替换为 none/None/NONE/nOnE 四种变体,")
        d1.setFont(Font(_FONT, Font.PLAIN, 15))
        d1.setForeground(Color(100, 100, 100))
        body.add(d1)
        d1b = JLabel(u"  清空签名后重放请求。若响应与原始响应相似度超过阈值, 则判定为 JWT 签名验证绕过漏洞。")
        d1b.setFont(Font(_FONT, Font.PLAIN, 15))
        d1b.setForeground(Color(100, 100, 100))
        body.add(d1b)
        body.add(Box.createVerticalStrut(6))
        d1c = JLabel(u"  [多JWT] 当请求中包含多个JWT时, 会同时替换所有JWT, 全部绕过后响应仍相似才判定为漏洞。")
        d1c.setFont(Font(_FONT, Font.PLAIN, 15))
        d1c.setForeground(Color(142, 68, 173))
        body.add(d1c)
        body.add(Box.createVerticalStrut(20))

        self._chk_jwt_brute_scan = JCheckBox(u"  启用 HMAC 密钥爆破被动扫描  ", True)
        self._chk_jwt_brute_scan.setFont(Font(_FONT, Font.BOLD, 17))
        self._chk_jwt_brute_scan.setForeground(Color(142, 68, 173))
        body.add(self._chk_jwt_brute_scan)
        body.add(Box.createVerticalStrut(6))
        d2 = JLabel(u"  对 HS256/HS384/HS512 签名的 JWT, 使用 [密钥爆破] 页面中的字典离线尝试,")
        d2.setFont(Font(_FONT, Font.PLAIN, 15))
        d2.setForeground(Color(100, 100, 100))
        body.add(d2)
        d2b = JLabel(u"  若成功爆破出密钥, 用该密钥重新签名并重放验证, 确认后在扫描结果中标记漏洞和密钥。")
        d2b.setFont(Font(_FONT, Font.PLAIN, 15))
        d2b.setForeground(Color(100, 100, 100))
        body.add(d2b)
        body.add(Box.createVerticalStrut(20))

        note = JLabel(u"  检测结果会出现在 [扫描结果] Tab, IDOR标签列显示 JWT, 认证类型列显示具体漏洞类型。")
        note.setFont(Font(_FONT, Font.PLAIN, 15))
        note.setForeground(Color(100, 100, 100))
        body.add(note)
        body.add(Box.createVerticalStrut(6))
        note2 = JLabel(u"  每个唯一的 JWT Token 组合仅扫描一次, 不会重复检测。")
        note2.setFont(Font(_FONT, Font.PLAIN, 15))
        note2.setForeground(Color(100, 100, 100))
        body.add(note2)

        body.add(Box.createVerticalGlue())
        p.add(body, BorderLayout.NORTH)
        parent_tabs.addTab(u" 被动扫描 ", p)

    def _build_jwt_ts_subtab(self, parent_tabs):
        p = JPanel(BorderLayout())
        p.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20))
        body = JPanel()
        body.setLayout(BoxLayout(body, BoxLayout.Y_AXIS))

        info = JLabel(u"  用于转换 JWT 中 exp / iat / nbf 等字段的 Unix 时间戳。")
        info.setFont(Font(_FONT, Font.PLAIN, 15))
        info.setForeground(Color(100, 100, 100))
        body.add(info)
        body.add(Box.createVerticalStrut(18))

        row1 = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        lbl1 = JLabel(u"Unix 时间戳:")
        lbl1.setFont(Font(_FONT, Font.PLAIN, 15))
        row1.add(lbl1)
        self._txt_ts_unix = JTextField("", 14)
        self._txt_ts_unix.setFont(Font(_FONT, Font.PLAIN, 15))
        row1.add(self._txt_ts_unix)
        b_t2d = JButton(u" -> 转为日期 ")
        b_t2d.setFont(Font(_FONT, Font.PLAIN, 15))
        b_t2d.addActionListener(lambda e: self._ts_to_date())
        row1.add(b_t2d)
        b_now = JButton(u" 当前时间 ")
        b_now.setFont(Font(_FONT, Font.PLAIN, 15))
        b_now.addActionListener(lambda e: self._ts_now())
        row1.add(b_now)
        row1.setMaximumSize(Dimension(32767, 42))
        body.add(row1)
        body.add(Box.createVerticalStrut(12))

        row2 = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        lbl2 = JLabel(u"日期时间:    ")
        lbl2.setFont(Font(_FONT, Font.PLAIN, 15))
        row2.add(lbl2)
        self._txt_ts_date = JTextField("", 36)
        self._txt_ts_date.setFont(Font(_FONT, Font.PLAIN, 15))
        row2.add(self._txt_ts_date)
        b_d2t = JButton(u" -> 转为Unix ")
        b_d2t.setFont(Font(_FONT, Font.PLAIN, 15))
        b_d2t.addActionListener(lambda e: self._date_to_ts())
        row2.add(b_d2t)
        row2.setMaximumSize(Dimension(32767, 42))
        body.add(row2)
        body.add(Box.createVerticalStrut(16))

        hint = JLabel(u"  日期格式: YYYY-MM-DD HH:MM:SS    输出同时显示 Local 和 UTC 两个时区")
        hint.setFont(Font(_FONT, Font.PLAIN, 15))
        hint.setForeground(Color(150, 150, 150))
        body.add(hint)
        body.add(Box.createVerticalGlue())
        p.add(body, BorderLayout.NORTH)
        parent_tabs.addTab(u" 时间戳工具 ", p)

    # ================================================================
    #  JWT interactive helpers
    # ================================================================

    def _b64url_decode(self, s):
        s = s.encode("ascii") if isinstance(s, unicode) else s
        s = s.strip().replace("-", "+").replace("_", "/")
        pad = 4 - len(s) % 4
        if pad != 4:
            s += "=" * pad
        return base64.b64decode(s).decode("utf-8")

    def _b64url_encode(self, data):
        if isinstance(data, unicode):
            data = data.encode("utf-8")
        return base64.b64encode(data).replace("+", "-").replace("/", "_").rstrip("=")

    def _jwt_decode(self):
        try:
            token = self._txt_jwt_input.getText().strip()
            parts = token.split(".")
            if len(parts) != 3:
                self._txt_jwt_header.setText(u"错误: JWT 格式无效, 需要 header.payload.signature 三段")
                return
            hdr = json.loads(self._b64url_decode(parts[0]))
            pld = json.loads(self._b64url_decode(parts[1]))
            self._txt_jwt_header.setText(json.dumps(hdr, indent=2, ensure_ascii=False, sort_keys=True))
            self._txt_jwt_payload.setText(json.dumps(pld, indent=2, ensure_ascii=False, sort_keys=True))
            self._txt_jwt_sig.setText(parts[2])
            exp = pld.get("exp")
            if exp is not None:
                now = int(time.time())
                if int(exp) < now:
                    self._txt_jwt_payload.append(u"\n\n# >>> Token 已过期! exp=%s 当前=%s <<<" % (exp, now))
        except Exception as ex:
            self._txt_jwt_header.setText(u"解码失败: %s" % str(ex))

    def _jwt_encode(self):
        try:
            hdr_str = self._txt_jwt_header.getText().strip()
            pld_str = self._txt_jwt_payload.getText().strip()
            if "\n#" in pld_str:
                pld_str = pld_str[:pld_str.index("\n#")]
            sig = self._txt_jwt_sig.getText().strip()
            h = self._b64url_encode(json.dumps(json.loads(hdr_str), separators=(",", ":"), ensure_ascii=False))
            p = self._b64url_encode(json.dumps(json.loads(pld_str), separators=(",", ":"), ensure_ascii=False))
            self._txt_jwt_input.setText(h + "." + p + "." + sig)
        except Exception as ex:
            self._txt_jwt_input.setText(u"编码失败: %s" % str(ex))

    def _jwt_encode_no_sig(self):
        try:
            hdr_str = self._txt_jwt_header.getText().strip()
            pld_str = self._txt_jwt_payload.getText().strip()
            if "\n#" in pld_str:
                pld_str = pld_str[:pld_str.index("\n#")]
            h = self._b64url_encode(json.dumps(json.loads(hdr_str), separators=(",", ":"), ensure_ascii=False))
            p = self._b64url_encode(json.dumps(json.loads(pld_str), separators=(",", ":"), ensure_ascii=False))
            self._txt_jwt_input.setText(h + "." + p + ".")
        except Exception as ex:
            self._txt_jwt_input.setText(u"编码失败: %s" % str(ex))

    def _jwt_alg_none(self):
        try:
            token = self._txt_jwt_input.getText().strip()
            parts = token.split(".")
            if len(parts) != 3:
                self._txt_jwt_header.setText(u"错误: JWT 格式无效")
                return
            hdr = json.loads(self._b64url_decode(parts[0]))
            pld_b64 = parts[1]
            lines = [u"# === alg:none 攻击向量 (4 种变体) ===", u""]
            for alg_val in ["none", "None", "NONE", "nOnE"]:
                hdr_copy = dict(hdr)
                hdr_copy["alg"] = alg_val
                h = self._b64url_encode(json.dumps(hdr_copy, separators=(",", ":"), ensure_ascii=False))
                lines.append("# alg = %s" % alg_val)
                lines.append(h + "." + pld_b64 + ".")
                lines.append("")
            self._txt_jwt_input.setText("\n".join(lines))
            hdr["alg"] = "none"
            self._txt_jwt_header.setText(json.dumps(hdr, indent=2, ensure_ascii=False, sort_keys=True))
            self._txt_jwt_sig.setText("")
            pld = json.loads(self._b64url_decode(pld_b64))
            self._txt_jwt_payload.setText(json.dumps(pld, indent=2, ensure_ascii=False, sort_keys=True))
        except Exception as ex:
            self._txt_jwt_header.setText(u"alg:none 生成失败: %s" % str(ex))

    def _jwt_brute_start(self):
        self._txt_jwt_brute_result.setText(u"正在爆破, 请稍候...")
        self._executor.submit(lambda: self._jwt_brute())

    def _jwt_brute(self):
        try:
            from javax.crypto import Mac
            from javax.crypto.spec import SecretKeySpec
            from java.util import Base64 as JBase64
            from java.lang import String as JString

            token = self._txt_jwt_brute_token.getText().strip()
            if not token:
                SwingUtilities.invokeLater(
                    lambda: self._txt_jwt_brute_result.setText(u"请在上方粘贴 JWT Token"))
                return
            parts = token.split(".")
            if len(parts) != 3:
                SwingUtilities.invokeLater(
                    lambda: self._txt_jwt_brute_result.setText(u"JWT 格式无效 (需要三段以.分隔)"))
                return
            hdr = json.loads(self._b64url_decode(parts[0]))
            alg = hdr.get("alg", "")
            alg_map = {"HS256": "HmacSHA256", "HS384": "HmacSHA384", "HS512": "HmacSHA512"}
            if alg not in alg_map:
                msg = u"算法 '%s' 不是 HMAC 对称算法。\n仅支持: HS256, HS384, HS512。" % alg
                SwingUtilities.invokeLater(lambda: self._txt_jwt_brute_result.setText(msg))
                return
            java_alg = alg_map[alg]
            msg_bytes = JString(parts[0] + "." + parts[1]).getBytes("ASCII")
            target_sig = parts[2]
            encoder = JBase64.getUrlEncoder().withoutPadding()
            secrets = [s.strip() for s in self._txt_jwt_dict.getText().split("\n") if s.strip()]
            if not secrets:
                SwingUtilities.invokeLater(
                    lambda: self._txt_jwt_brute_result.setText(u"字典为空, 请填入密钥列表"))
                return
            found = None
            tried = 0
            total = len(secrets)
            for secret_str in secrets:
                tried += 1
                try:
                    key_bytes = JString(secret_str).getBytes("UTF-8")
                    key_spec = SecretKeySpec(key_bytes, java_alg)
                    mac = Mac.getInstance(java_alg)
                    mac.init(key_spec)
                    computed = encoder.encodeToString(mac.doFinal(msg_bytes))
                    if computed == target_sig:
                        found = secret_str
                        break
                except Exception:
                    continue
            if found:
                result = (u"[+] SECRET FOUND!\n\n"
                          u"  Key:       %s\n"
                          u"  Algorithm: %s\n"
                          u"  Tried:     %d / %d keys\n" % (found, alg, tried, total))
            else:
                result = (u"[-] 未找到匹配密钥\n\n"
                          u"  Algorithm: %s\n"
                          u"  Tried:     %d keys\n\n"
                          u"  可尝试添加更多密钥到字典中" % (alg, total))
            SwingUtilities.invokeLater(lambda: self._txt_jwt_brute_result.setText(result))
        except Exception as ex:
            err = u"爆破出错: %s" % str(ex)
            SwingUtilities.invokeLater(lambda: self._txt_jwt_brute_result.setText(err))

    # ---- Timestamp helpers ----

    def _ts_to_date(self):
        try:
            ts = int(self._txt_ts_unix.getText().strip())
            local_s = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
            utc_s = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts))
            self._txt_ts_date.setText("%s (Local) | %s (UTC)" % (local_s, utc_s))
        except Exception:
            self._txt_ts_date.setText(u"格式错误, 请输入整数时间戳")

    def _date_to_ts(self):
        try:
            raw = self._txt_ts_date.getText().strip()
            date_str = raw.split("(")[0].strip().split("|")[0].strip()
            ts = int(time.mktime(time.strptime(date_str, "%Y-%m-%d %H:%M:%S")))
            self._txt_ts_unix.setText(str(ts))
        except Exception:
            self._txt_ts_unix.setText(u"格式: YYYY-MM-DD HH:MM:SS")

    def _ts_now(self):
        now = int(time.time())
        self._txt_ts_unix.setText(str(now))
        local_s = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        utc_s = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(now))
        self._txt_ts_date.setText("%s (Local) | %s (UTC)" % (local_s, utc_s))

    # ================================================================
    #  JWT passive scan engine
    # ================================================================

    def _is_jwt(self, s):
        if not s or len(s) < 20 or s.count(".") != 2:
            return False
        try:
            hdr = json.loads(self._b64url_decode(s.split(".")[0]))
            return isinstance(hdr, dict) and "alg" in hdr
        except Exception:
            return False

    def _find_jwts_in_request(self, request_bytes):
        """Scan entire request for JWT tokens by locating 'eyJ' prefixes."""
        tokens = set()
        req_str = self._helpers.bytesToString(request_bytes)
        start = 0
        while True:
            idx = req_str.find("eyJ", start)
            if idx == -1:
                break
            end = idx
            while end < len(req_str) and req_str[end] not in (' ', '\t', '\r', '\n', '"', "'", ',', ';', '}', ']', '&', '='):
                end += 1
            candidate = req_str[idx:end]
            if len(candidate) >= 20 and candidate.count(".") == 2:
                if self._is_jwt(candidate):
                    tokens.add(candidate)
            start = idx + 3
        return list(tokens)

    def _replace_jwt_in_request(self, request_bytes, old_token, new_token):
        req_str = self._helpers.bytesToString(request_bytes)
        return self._helpers.stringToBytes(req_str.replace(old_token, new_token))

    def _brute_jwt_key(self, header_b64, payload_b64, signature, alg):
        """Offline HMAC brute-force. Returns found key or None."""
        from javax.crypto import Mac
        from javax.crypto.spec import SecretKeySpec
        from java.util import Base64 as JBase64
        from java.lang import String as JString

        alg_map = {"HS256": "HmacSHA256", "HS384": "HmacSHA384", "HS512": "HmacSHA512"}
        java_alg = alg_map.get(alg)
        if not java_alg:
            return None

        msg_bytes = JString(header_b64 + "." + payload_b64).getBytes("ASCII")
        encoder = JBase64.getUrlEncoder().withoutPadding()
        secrets = [s.strip() for s in self._txt_jwt_dict.getText().split("\n") if s.strip()]
        for secret_str in secrets:
            try:
                key_bytes = JString(secret_str).getBytes("UTF-8")
                key_spec = SecretKeySpec(key_bytes, java_alg)
                mac = Mac.getInstance(java_alg)
                mac.init(key_spec)
                if encoder.encodeToString(mac.doFinal(msg_bytes)) == signature:
                    return secret_str
            except Exception:
                continue
        return None

    def _sign_jwt(self, header_b64, payload_b64, key, alg):
        """Sign header.payload with the given key, return full JWT string."""
        from javax.crypto import Mac
        from javax.crypto.spec import SecretKeySpec
        from java.util import Base64 as JBase64
        from java.lang import String as JString

        alg_map = {"HS256": "HmacSHA256", "HS384": "HmacSHA384", "HS512": "HmacSHA512"}
        msg_bytes = JString(header_b64 + "." + payload_b64).getBytes("ASCII")
        key_bytes = JString(key).getBytes("UTF-8")
        key_spec = SecretKeySpec(key_bytes, alg_map[alg])
        mac = Mac.getInstance(alg_map[alg])
        mac.init(key_spec)
        encoder = JBase64.getUrlEncoder().withoutPadding()
        sig = encoder.encodeToString(mac.doFinal(msg_bytes))
        return header_b64 + "." + payload_b64 + "." + sig

    def _run_jwt_scan(self, http_service, original_req, original_res, url):
        try:
            jwts = self._find_jwts_in_request(original_req)
            if not jwts:
                return

            req_info = self._helpers.analyzeRequest(original_req)
            method = req_info.getMethod()
            orig_res_info = self._helpers.analyzeResponse(original_res)
            orig_body_raw = self._helpers.bytesToString(original_res[orig_res_info.getBodyOffset():])
            orig_body = orig_body_raw[:_MAX_BODY_BYTES] if len(orig_body_raw) > _MAX_BODY_BYTES else orig_body_raw
            threshold = float(self._txt_similarity.getText())

            if self._chk_jwt_alg_none_scan.isSelected():
                alg_none_key = ("alg_none",) + tuple(sorted(jwts))
                self._lock.acquire()
                try:
                    if alg_none_key in self._scanned_jwts:
                        do_alg_none = False
                    else:
                        self._scanned_jwts.add(alg_none_key)
                        do_alg_none = True
                finally:
                    self._lock.release()

                if do_alg_none:
                    for alg_val in ["none", "None", "NONE", "nOnE"]:
                        try:
                            new_req = original_req
                            for old_token in jwts:
                                parts = old_token.split(".")
                                hdr = json.loads(self._b64url_decode(parts[0]))
                                hdr_copy = dict(hdr)
                                hdr_copy["alg"] = alg_val
                                h_b64 = self._b64url_encode(
                                    json.dumps(hdr_copy, separators=(",", ":"), ensure_ascii=False))
                                new_jwt = h_b64 + "." + parts[1] + "."
                                new_req = self._replace_jwt_in_request(new_req, old_token, new_jwt)
                            resp = self._callbacks.makeHttpRequest(http_service, new_req)
                            if not resp or not resp.getResponse():
                                continue
                            res_bytes = resp.getResponse()
                            res_info = self._helpers.analyzeResponse(res_bytes)
                            nb_raw = self._helpers.bytesToString(res_bytes[res_info.getBodyOffset():])
                            new_body = nb_raw[:_MAX_BODY_BYTES] if len(nb_raw) > _MAX_BODY_BYTES else nb_raw
                            status_code = res_info.getStatusCode()
                            sim = difflib.SequenceMatcher(None, orig_body, new_body).ratio() * 100
                            if sim >= threshold and status_code not in (401, 403):
                                jwt_count = len(jwts)
                                label = u"JWT:alg:none(%s)x%d" % (alg_val, jwt_count) if jwt_count > 1 \
                                    else u"JWT:alg:none(%s)" % alg_val
                                entry = LogEntry(
                                    self._log.size(),
                                    self._callbacks.saveBuffersToTempFiles(resp),
                                    url, method, label,
                                    u"JWT", status_code, len(new_body), round(sim, 2))
                                self._add_log(entry)
                                break
                        except Exception:
                            traceback.print_exc(file=self._stderr)
                            continue

            if self._chk_jwt_brute_scan.isSelected():
                for old_token in jwts:
                    brute_key = ("brute", old_token)
                    self._lock.acquire()
                    try:
                        if brute_key in self._scanned_jwts:
                            continue
                        self._scanned_jwts.add(brute_key)
                    finally:
                        self._lock.release()

                    parts = old_token.split(".")
                    try:
                        hdr = json.loads(self._b64url_decode(parts[0]))
                    except Exception:
                        continue
                    alg = hdr.get("alg", "")
                    if alg not in ("HS256", "HS384", "HS512"):
                        continue

                    try:
                        found_key = self._brute_jwt_key(parts[0], parts[1], parts[2], alg)
                        if found_key:
                            re_signed = self._sign_jwt(parts[0], parts[1], found_key, alg)
                            new_req = self._replace_jwt_in_request(original_req, old_token, re_signed)
                            resp = self._callbacks.makeHttpRequest(http_service, new_req)
                            if resp and resp.getResponse():
                                res_bytes = resp.getResponse()
                                res_info = self._helpers.analyzeResponse(res_bytes)
                                nb_raw = self._helpers.bytesToString(res_bytes[res_info.getBodyOffset():])
                                new_body = nb_raw[:_MAX_BODY_BYTES] if len(nb_raw) > _MAX_BODY_BYTES else nb_raw
                                status_code = res_info.getStatusCode()
                                sim = difflib.SequenceMatcher(None, orig_body, new_body).ratio() * 100
                                key_display = found_key if len(found_key) <= 30 else found_key[:27] + "..."
                                entry = LogEntry(
                                    self._log.size(),
                                    self._callbacks.saveBuffersToTempFiles(resp),
                                    url, method, u"JWT:WeakKey=%s" % key_display,
                                    u"JWT", status_code, len(new_body), round(sim, 2))
                                self._add_log(entry)
                    except Exception:
                        traceback.print_exc(file=self._stderr)
        except Exception:
            traceback.print_exc(file=self._stderr)

    # ================================================================
    #  Context menu (right-click)
    # ================================================================

    def createMenuItems(self, invocation):
        menu_list = ArrayList()
        item = JMenuItem(u"\u53d1\u9001\u5230 AuthMatrix Pro+")
        item.setFont(Font(_FONT, Font.PLAIN, 14))
        item.addActionListener(lambda e: self._handle_context_menu(invocation))
        menu_list.add(item)
        return menu_list

    def _handle_context_menu(self, invocation):
        messages = invocation.getSelectedMessages()
        if not messages:
            return
        for msg in messages:
            http_service = msg.getHttpService()
            request = msg.getRequest()
            response = msg.getResponse()
            if not request or not response:
                continue
            req_info = self._helpers.analyzeRequest(msg)
            url = req_info.getUrl()
            method = req_info.getMethod()
            path = url.getPath()
            self._executor.submit(
                lambda hs=http_service, rq=request, rs=response,
                       u=url, m=method, p=path:
                    self._run_scan(hs, rq, rs, u, m, p))
            if self._chk_jwt_alg_none_scan.isSelected() or self._chk_jwt_brute_scan.isSelected():
                self._executor.submit(
                    lambda hs=http_service, rq=request, rs=response, u=url:
                        self._run_jwt_scan(hs, rq, rs, u))
        SwingUtilities.invokeLater(lambda: self._main_panel.setSelectedIndex(3))

    # ================================================================
    #  IDOR scan logic
    # ================================================================

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if toolFlag == self._callbacks.TOOL_EXTENDER:
            return
        if not self._chk_enable.isSelected() or messageIsRequest:
            return
        req_info = self._helpers.analyzeRequest(messageInfo)
        url = req_info.getUrl()
        if not self._is_target_host(url.getHost()):
            return
        path = url.getPath()
        path_lower = path.lower()
        white = self._txt_path_white.getText().strip()
        black = self._txt_path_black.getText().strip()
        if white and not any(w.strip().lower() in path_lower for w in white.split(",") if w.strip()):
            return
        if black:
            skip = False
            for b in black.split(","):
                b = b.strip()
                if not b:
                    continue
                if b.startswith("."):
                    if path_lower.endswith(b.lower()):
                        skip = True
                        break
                else:
                    if b.lower() in path_lower:
                        skip = True
                        break
            if skip:
                return
        method = req_info.getMethod()

        http_service = messageInfo.getHttpService()
        request = messageInfo.getRequest()
        response = messageInfo.getResponse()

        method_cb = self._methods.get(method)
        if method_cb is not None and method_cb.isSelected():
            self._executor.submit(
                lambda hs=http_service, rq=request, rs=response,
                       u=url, m=method, p=path:
                    self._run_scan(hs, rq, rs, u, m, p))

        if self._chk_jwt_alg_none_scan.isSelected() or self._chk_jwt_brute_scan.isSelected():
            self._executor.submit(
                lambda hs=http_service, rq=request, rs=response, u=url:
                    self._run_jwt_scan(hs, rq, rs, u))

    def _is_target_host(self, host):
        for t in self._txt_hosts.getText().split("\n"):
            if t.strip() == "*" or t.strip() == host:
                return True
        return False

    @staticmethod
    def _kw_match_path(kw, path_lower):
        """Word-boundary match: keyword must be bordered by path separators or string edges."""
        start = 0
        kw_len = len(kw)
        while True:
            idx = path_lower.find(kw, start)
            if idx == -1:
                return False
            before_ok = (idx == 0 or path_lower[idx - 1] in _PATH_BOUNDARY)
            end_pos = idx + kw_len
            after_ok = (end_pos >= len(path_lower) or path_lower[end_pos] in _PATH_BOUNDARY)
            if before_ok and after_ok:
                return True
            start = idx + 1

    @staticmethod
    def _last_path_segment(path):
        """Extract the last non-empty segment of a URL path."""
        segments = [s for s in path.split("/") if s]
        return segments[-1].lower() if segments else ""

    def _classify_cud(self, method, path):
        cud = set()
        last_seg = self._last_path_segment(path)
        if self._chk_create_active.isSelected() and last_seg:
            kws = [k.strip().lower() for k in self._txt_create_path.getText().split(",") if k.strip()]
            if any(self._kw_match_path(kw, last_seg) for kw in kws):
                cud.add("create")
        if self._chk_update_active.isSelected():
            if method in ("PUT", "PATCH"):
                cud.add("update")
            elif last_seg:
                kws = [k.strip().lower() for k in self._txt_update_path.getText().split(",") if k.strip()]
                if any(self._kw_match_path(kw, last_seg) for kw in kws):
                    cud.add("update")
        if self._chk_delete_active.isSelected():
            if method == "DELETE":
                cud.add("delete")
            elif last_seg:
                kws = [k.strip().lower() for k in self._txt_delete_path.getText().split(",") if k.strip()]
                if any(self._kw_match_path(kw, last_seg) for kw in kws):
                    cud.add("delete")
        return cud

    def _check_cud_keywords(self, body_lower, cud_type):
        kw_src = {"create": self._txt_create_resp, "update": self._txt_update_resp,
                  "delete": self._txt_delete_resp}.get(cud_type)
        if kw_src is None:
            return False
        kws = [k.strip().lower() for k in kw_src.getText().split(",") if k.strip()]
        return any(kw in body_lower for kw in kws)

    def _run_scan(self, http_service, original_req, original_res, url, method, path):
        try:
            orig_req_info = self._helpers.analyzeRequest(original_req)
            orig_headers_list = list(orig_req_info.getHeaders())
            orig_params_list = list(orig_req_info.getParameters())

            orig_h_names = set()
            for h in orig_headers_list[1:]:
                if ":" in h:
                    orig_h_names.add(h.split(":", 1)[0].strip().lower())
            orig_p_names = set(p.getName() for p in orig_params_list)

            def filt_h(d):
                return {k: v for k, v in d.items() if k.lower() in orig_h_names}

            def filt_p(d):
                return {k: v for k, v in d.items() if k in orig_p_names}

            h_h = filt_h(self._horiz_h_model.getData())
            h_p = filt_p(self._horiz_p_model.getData())
            v_h = filt_h(self._vert_h_model.getData())
            v_p = filt_p(self._vert_p_model.getData())
            u_h = filt_h(self._unauth_h_model.getData())
            u_p = filt_p(self._unauth_p_model.getData())

            all_h_keys = list(set(
                list(u_h.keys()) + list(h_h.keys()) + list(v_h.keys())))
            all_p_keys = list(set(
                list(u_p.keys()) + list(h_p.keys()) + list(v_p.keys())))

            def is_redundant(replace_h, replace_p):
                for rk, rv in replace_h.items():
                    for oh in orig_headers_list:
                        if ":" in oh:
                            pts = oh.split(":", 1)
                            if pts[0].strip().lower() == rk.lower() and pts[1].strip() == rv:
                                return True
                for rk, rv in replace_p.items():
                    for op in orig_params_list:
                        if op.getName() == rk and op.getValue() == rv:
                            return True
                return False

            tasks = []
            if self._chk_unauth_active.isSelected() and (all_h_keys or all_p_keys):
                tasks.append({"type": u"未授权(物理删除)", "h": {},
                              "p": {k: None for k in all_p_keys}, "rem_h": all_h_keys})
                if (u_h or u_p) and not is_redundant(u_h, u_p):
                    tasks.append({"type": u"未授权(GuestToken)", "h": u_h, "p": u_p,
                                  "rem_h": all_h_keys})
            if self._chk_horiz_active.isSelected() and (h_h or h_p) and not is_redundant(h_h, h_p):
                tasks.append({"type": u"水平越权", "h": h_h, "p": h_p, "rem_h": []})
            if self._chk_vert_active.isSelected() and (v_h or v_p) and not is_redundant(v_h, v_p):
                tasks.append({"type": u"垂直越权", "h": v_h, "p": v_p, "rem_h": []})
            if not tasks:
                return

            orig_res_info = self._helpers.analyzeResponse(original_res)
            orig_body = self._helpers.bytesToString(original_res[orig_res_info.getBodyOffset():])
            if len(orig_body) > _MAX_BODY_BYTES:
                orig_body = orig_body[:_MAX_BODY_BYTES]
            threshold = float(self._txt_similarity.getText())
            neg_keys = [k.strip().lower() for k in self._txt_neg_keys.getText().split(",") if k.strip()]
            cud_types = self._classify_cud(method, path)

            for t in tasks:
                new_req = self._modify_request_complex(original_req, t["h"], t["p"], t["rem_h"])
                resp = self._callbacks.makeHttpRequest(http_service, new_req)
                if not resp or not resp.getResponse():
                    continue
                res_bytes = resp.getResponse()
                res_info = self._helpers.analyzeResponse(res_bytes)
                new_body = self._helpers.bytesToString(res_bytes[res_info.getBodyOffset():])
                if len(new_body) > _MAX_BODY_BYTES:
                    new_body = new_body[:_MAX_BODY_BYTES]
                new_body_lower = new_body.lower()
                status_code = res_info.getStatusCode()
                neg_hit = any(nk in new_body_lower for nk in neg_keys)
                sim = difflib.SequenceMatcher(None, orig_body, new_body).ratio() * 100
                crud_tags = []

                if not neg_hit and sim >= threshold:
                    crud_tags.append(u"查")
                for cud_type in cud_types:
                    tag_label = {"create": u"增", "update": u"改", "delete": u"删"}[cud_type]
                    sim_pass = (not neg_hit) and (sim >= threshold)
                    kw_pass = (status_code not in (401, 403)
                               and self._check_cud_keywords(new_body_lower, cud_type))
                    if sim_pass or kw_pass:
                        crud_tags.append(tag_label)

                tag_str = "+".join(crud_tags) if crud_tags else u"安全"
                entry = LogEntry(self._log.size(), self._callbacks.saveBuffersToTempFiles(resp),
                                 url, method, t["type"], tag_str, status_code,
                                 len(new_body), round(sim, 2))
                self._add_log(entry)
        except Exception:
            traceback.print_exc(file=self._stderr)

    # ================================================================
    #  Request modification
    # ================================================================

    def _modify_request_complex(self, request_bytes, replace_headers, replace_params, remove_headers):
        req_info = self._helpers.analyzeRequest(request_bytes)
        headers = list(req_info.getHeaders())
        orig_h_lower = set()
        for i in range(1, len(headers)):
            if ":" in headers[i]:
                orig_h_lower.add(headers[i].split(":", 1)[0].strip().lower())
        new_headers = [headers[0], SCANNER_TAG_KEY + ": active"]
        rep_h_l = [k.lower() for k in replace_headers.keys()]
        rem_h_l = [k.lower() for k in remove_headers]
        for i in range(1, len(headers)):
            k = headers[i].split(":", 1)[0].strip().lower()
            if k == SCANNER_TAG_KEY.lower() or k in rep_h_l or k in rem_h_l:
                continue
            new_headers.append(headers[i])
        for k, v in replace_headers.items():
            if k.lower() in orig_h_lower:
                new_headers.append(k + ": " + v)
        work_req = self._helpers.buildHttpMessage(new_headers, request_bytes[req_info.getBodyOffset():])
        if not replace_params:
            return work_req
        for p_key, p_val in replace_params.items():
            curr_info = self._helpers.analyzeRequest(work_req)
            for p in curr_info.getParameters():
                if p.getName() == p_key:
                    if p_val is None:
                        work_req = self._helpers.removeParameter(work_req, p)
                    else:
                        new_p = self._helpers.buildParameter(p_key, p_val, p.getType())
                        work_req = self._helpers.updateParameter(work_req, new_p)
                    break
        return work_req

    # ================================================================
    #  Log & UI callbacks
    # ================================================================

    def _add_log(self, entry):
        self._lock.acquire()
        try:
            if self._log.size() >= _MAX_LOG_ENTRIES:
                if not getattr(self, '_log_full_warned', False):
                    self._log_full_warned = True
                    self._stdout.println(
                        "[!] Max log entries (%d). Clear results to continue." % _MAX_LOG_ENTRIES)
                return
            row = self._log.size()
            self._log.add(entry)
            total = self._log.size()
            vuln = sum(1 for i in range(total)
                       if self._log.get(i).crud_tags != u"安全")
            SwingUtilities.invokeLater(lambda: (
                self._table_model.fireTableRowsInserted(row, row),
                self._lbl_count.setText(u" 共 %d 条记录 / %d 条告警 " % (total, vuln))))
        finally:
            self._lock.release()

    def _clear_results(self, event):
        self._lock.acquire()
        try:
            self._log.clear()
            self._table_model.fireTableDataChanged()
            self._lbl_count.setText(u" 共 0 条记录 / 0 条告警 ")
            self._scanned_jwts.clear()
            self._log_full_warned = False
            self._txt_search.setText("")
        finally:
            self._lock.release()

    def getTabCaption(self):
        return "AuthMatrix Pro+"

    def getUiComponent(self):
        return self._main_panel

    def _table_selection_changed(self, event):
        row = self._table.getSelectedRow()
        if row == -1:
            return
        try:
            model_row = self._table.convertRowIndexToModel(row)
            entry = self._log.get(model_row)
            self._current_request = entry.requestResponse
            self._request_viewer.setMessage(entry.requestResponse.getRequest(), True)
            self._response_viewer.setMessage(entry.requestResponse.getResponse(), False)
        except Exception:
            pass

    def getHttpService(self):
        return self._current_request.getHttpService()

    def getRequest(self):
        return self._current_request.getRequest()

    def getResponse(self):
        return self._current_request.getResponse()


# ====================================================================
#  Data model & Renderers
# ====================================================================

class LogEntry:
    def __init__(self, id, rr, url, method, auth_type, crud_tags, status, length, similarity):
        self.id = id
        self.requestResponse = rr
        self.url = url
        self.method = method
        self.auth_type = auth_type
        self.crud_tags = crud_tags
        self.status = status
        self.length = length
        self.similarity = similarity


class LogTableModel(AbstractTableModel):
    COLS = ["ID", "Method", "URL", u"认证类型", u"IDOR标签", "Status", "Length", "Sim%"]

    def __init__(self, log):
        self._log = log

    def getRowCount(self):
        return self._log.size()

    def getColumnCount(self):
        return len(self.COLS)

    def getColumnName(self, col):
        return self.COLS[col]

    def getValueAt(self, row, col):
        e = self._log.get(row)
        if col == 0: return e.id
        if col == 1: return e.method
        if col == 2: return str(e.url)
        if col == 3: return e.auth_type
        if col == 4: return e.crud_tags
        if col == 5: return e.status
        if col == 6: return e.length
        if col == 7: return e.similarity
        return ""


class CrudTagRenderer(DefaultTableCellRenderer):
    def getTableCellRendererComponent(self, table, value, isSelected, hasFocus, row, col):
        c = super(CrudTagRenderer, self).getTableCellRendererComponent(table, value, isSelected, hasFocus, row, col)
        if not isSelected and value:
            val = value if isinstance(value, unicode) else unicode(str(value), "utf-8")
            if u"JWT" in val: c.setForeground(Color(142, 68, 173))
            elif u"删" in val: c.setForeground(Color(192, 57, 43))
            elif u"改" in val: c.setForeground(Color(211, 84, 0))
            elif u"增" in val: c.setForeground(Color(39, 174, 96))
            elif u"安全" in val: c.setForeground(Color(160, 160, 160))
            else: c.setForeground(Color(41, 128, 185))
        c.setFont(Font(_FONT, Font.BOLD, 15))
        return c
