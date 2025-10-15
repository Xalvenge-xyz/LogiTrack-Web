from __future__ import annotations
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional
from flask import Flask, g, redirect, render_template, request, session, url_for

app = Flask(__name__, static_folder="static", template_folder="templates")
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-this-secret-key")
DB_PATH = os.path.join(os.path.dirname(__file__), "logisticsdb.db")


def get_db() -> sqlite3.Connection:
    db = getattr(g, "_db", None)
    if db is None:
        db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON;")
        g._db = db
    return db


def close_db(_: Optional[BaseException] = None) -> None:
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()
        g._db = None


app.teardown_appcontext(close_db)


def query(sql: str, params: Iterable[Any] = ()) -> List[sqlite3.Row]:
    cur = get_db().execute(sql, tuple(params))
    rows = cur.fetchall()
    cur.close()
    return rows


def execute(sql: str, params: Iterable[Any] = ()) -> int:
    db = get_db()
    cur = db.execute(sql, tuple(params))
    db.commit()
    rowid = cur.lastrowid
    cur.close()
    return rowid


def init_db() -> None:
    execute(
        """
        CREATE TABLE IF NOT EXISTS tbl_accounts (
            acc_id INTEGER PRIMARY KEY AUTOINCREMENT,
            acc_name TEXT NOT NULL,
            acc_email TEXT UNIQUE NOT NULL,
            acc_pass TEXT NOT NULL,
            acc_contact TEXT,
            acc_role TEXT NOT NULL,
            acc_status TEXT DEFAULT 'Pending Approval'
        );
        """
    )

    execute(
        """
        CREATE TABLE IF NOT EXISTS tbl_warehouse (
            warehouse_id INTEGER PRIMARY KEY AUTOINCREMENT,
            warehouse_name TEXT NOT NULL,
            warehouse_location TEXT NOT NULL,
            warehouse_status TEXT DEFAULT 'Active'
        );
        """
    )

    execute(
        """
        CREATE TABLE IF NOT EXISTS tbl_orders (
            order_id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_name TEXT NOT NULL,
            pickup_address TEXT NOT NULL,
            dropoff_address TEXT NOT NULL,
            package_desc TEXT NOT NULL,
            weight REAL NOT NULL,
            size TEXT NOT NULL,
            delivery_type TEXT NOT NULL,
            estimated_fee REAL NOT NULL,
            payment_method TEXT NOT NULL,
            tracking_number TEXT UNIQUE NOT NULL,
            status TEXT DEFAULT 'Pending',
            warehouse_id INTEGER,
            warehouse_assigned TEXT DEFAULT 'No',
            order_date DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (warehouse_id) REFERENCES tbl_warehouse(warehouse_id)
        );
        """
    )

    execute(
        """
        CREATE TABLE IF NOT EXISTS tbl_shipment (
            shipment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            warehouse_id INTEGER NOT NULL,
            status TEXT DEFAULT 'In Transit',
            mode TEXT DEFAULT 'Pending Courier',
            assigned_date DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (order_id) REFERENCES tbl_orders(order_id),
            FOREIGN KEY (warehouse_id) REFERENCES tbl_warehouse(warehouse_id)
        );
        """
    )

    execute(
        """
        CREATE TABLE IF NOT EXISTS tbl_staff_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            staff_name TEXT NOT NULL,
            action TEXT NOT NULL,
            log_date DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        """
    )

    sa_exists = query("SELECT 1 FROM tbl_accounts WHERE acc_role='Super Admin' LIMIT 1")
    if not sa_exists:
        execute(
            "INSERT INTO tbl_accounts (acc_name, acc_email, acc_pass, acc_contact, acc_role, acc_status) VALUES (?,?,?,?,?,?)",
            (
                "Super Admin",
                "superadmin@local",
                "admin123",
                "",
                "Super Admin",
                "Approved",
            ),
        )


def current_user() -> Optional[sqlite3.Row]:
    uid = session.get("user_id")
    if not uid:
        return None
    rows = query("SELECT * FROM tbl_accounts WHERE acc_id=?", (uid,))
    return rows[0] if rows else None


def login_required(role: Optional[str] = None):
    def decorator(view):
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                return redirect(url_for("login"))
            if role and user["acc_role"] != role:
                if not (role == "Admin" and user["acc_role"] == "Super Admin"):
                    return redirect(url_for("index"))
            return view(*args, **kwargs)
        wrapped.__name__ = view.__name__
        return wrapped
    return decorator

@app.route("/")
def index():
    user = current_user()
    if not user:
        return render_template("index.html")
    role = user["acc_role"]
    if role == "Customer":
        return redirect(url_for("customer_dashboard"))
    if role == "Staff":
        return redirect(url_for("staff_dashboard"))
    if role == "Admin":
        return redirect(url_for("admin_dashboard"))
    if role == "Super Admin":
        return redirect(url_for("superadmin_dashboard"))
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        user_type = request.form.get("user_type", "customer")
        selected_role = request.form.get("role") or ("Customer" if user_type == "customer" else "Staff")

        rows = query(
            "SELECT * FROM tbl_accounts WHERE acc_email=? AND acc_pass=?",
            (email, password),
        )
        if not rows:
            return render_template("login.html", error="Invalid email or password.")

        user = rows[0]
        # Enforce portal selection
        if user_type == "customer" and user["acc_role"] != "Customer":
            return render_template("login.html", error="Selected Customer portal, but account is not Customer.")
        if user_type == "staff" and user["acc_role"] != selected_role:
            return render_template("login.html", error=f"Selected {selected_role} portal, but account role is {user['acc_role']}.")

        status = user["acc_status"]
        if status.lower() != "approved" and user["acc_role"] != "Super Admin":
            return render_template(
                "login.html", error=f"Your account is {status}. Please wait for approval."
            )
        session["user_id"] = user["acc_id"]
        return redirect(url_for("index"))
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/contact")
def contact():
    return render_template("contact.html")


@app.route("/register/customer", methods=["GET", "POST"])
def register_customer():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        contact = request.form.get("contact", "").strip()
        password = request.form.get("password", "")
        if not name or not email or not password:
            return render_template("register_customer.html", error="All required fields must be filled.")
        exists = query("SELECT 1 FROM tbl_accounts WHERE acc_email=?", (email,))
        if exists:
            return render_template("register_customer.html", error="Email already exists.")
        execute(
            "INSERT INTO tbl_accounts (acc_name, acc_email, acc_pass, acc_contact, acc_role, acc_status) VALUES (?,?,?,?,?,?)",
            (name, email, password, contact, "Customer", "Approved"),
        )
        user = query("SELECT * FROM tbl_accounts WHERE acc_email=?", (email,))[0]
        session["user_id"] = user["acc_id"]
        return redirect(url_for("customer_dashboard"))
    return render_template("register_customer.html")


@app.route("/register/staff", methods=["GET", "POST"])
def register_staff():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        contact = request.form.get("contact", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "Staff")
        if role not in ("Staff", "Admin"):
            role = "Staff"
        if not name or not email or not password:
            return render_template("register_staff.html", error="All required fields must be filled.")
        exists = query("SELECT 1 FROM tbl_accounts WHERE acc_email=?", (email,))
        if exists:
            return render_template("register_staff.html", error="Email already exists.")
        execute(
            "INSERT INTO tbl_accounts (acc_name, acc_email, acc_pass, acc_contact, acc_role, acc_status) VALUES (?,?,?,?,?,?)",
            (name, email, password, contact, role, "Pending Approval"),
        )
        return render_template(
            "register_staff.html",
            message=(
                "Registration submitted. Your account is pending approval by "
                + ("Super Admin" if role == "Admin" else "Admin")
                + "."
            ),
        )
    return render_template("register_staff.html")


@app.route("/dashboard/customer")
@login_required("Customer")
def customer_dashboard():
    user = current_user()
    username = user["acc_name"]
    active_orders = query(
        """
        SELECT tracking_number, pickup_address, dropoff_address, package_desc, estimated_fee, status
        FROM tbl_orders WHERE customer_name=? AND status NOT IN ('Delivered','Cancelled')
        ORDER BY order_date DESC
        """,
        (username,),
    )
    history = query(
        """
        SELECT tracking_number, pickup_address, dropoff_address, package_desc, estimated_fee
        FROM tbl_orders WHERE customer_name=? AND status='Delivered' ORDER BY order_date DESC
        """,
        (username,),
    )
    shipments = query(
        "SELECT tracking_number, status FROM tbl_orders WHERE customer_name=? ORDER BY order_date DESC",
        (username,),
    )
    return render_template(
        "dashboard_customer.html",
        user=user,
        active_orders=active_orders,
        history=history,
        shipments=shipments,
    )


@app.route("/orders/create", methods=["POST"])
@login_required("Customer")
def create_order():
    user = current_user()
    username = user["acc_name"]
    pickup = request.form.get("pickup", "").strip()
    dropoff = request.form.get("dropoff", "").strip()
    description = request.form.get("description", "").strip()
    size = request.form.get("size", "Small")
    delivery_type = request.form.get("delivery_type", "Standard")
    payment_method = request.form.get("payment_method", "Cash on Delivery")
    try:
        weight = float(request.form.get("weight", "0").strip())
    except ValueError:
        weight = 0.0

    base_fee = 50.0
    weight_fee = weight * 10.0
    size_fee = 10.0 if size == "Small" else (20.0 if size == "Medium" else 40.0)
    type_fee = 30.0 if delivery_type == "Express" else 0.0
    estimated_fee = base_fee + weight_fee + size_fee + type_fee

    tracking_no = f"TRK{int(datetime.utcnow().timestamp()*1000)}"

    execute(
        """
        INSERT INTO tbl_orders (
            customer_name, pickup_address, dropoff_address, package_desc, weight, size, delivery_type,
            estimated_fee, payment_method, tracking_number, status
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            username,
            pickup,
            dropoff,
            description,
            weight,
            size,
            delivery_type,
            estimated_fee,
            payment_method,
            tracking_no,
            "Pending",
        ),
    )
    return redirect(url_for("customer_dashboard"))


@app.route("/dashboard/staff")
@login_required("Staff")
def staff_dashboard():
    user = current_user()
    return render_template("dashboard_staff.html", user=user)


@app.route("/staff/orders", methods=["GET", "POST"])
@login_required("Staff")
def staff_orders():
    user = current_user()
    if request.method == "POST":
        order_id = int(request.form.get("order_id"))
        warehouse_id = int(request.form.get("warehouse_id"))
        mode = request.form.get("mode", "Truck")
        execute(
            "UPDATE tbl_orders SET status='Approved', warehouse_id=?, warehouse_assigned='Yes' WHERE order_id=?",
            (warehouse_id, order_id),
        )
        execute(
            "INSERT INTO tbl_shipment (order_id, warehouse_id, mode, status) VALUES (?,?,?,?)",
            (order_id, warehouse_id, mode, "In Transit"),
        )
        execute(
            "INSERT INTO tbl_staff_logs (staff_name, action) VALUES (?, ?)",
            (user["acc_name"], f"Approved Order ID {order_id}, assigned WH {warehouse_id} via {mode}"),
        )
        return redirect(url_for("staff_orders"))

    pending_orders = query("SELECT * FROM tbl_orders WHERE status='Pending' ORDER BY order_date ASC")
    warehouses = query("SELECT * FROM tbl_warehouse WHERE warehouse_status='Active' ORDER BY warehouse_name ASC")
    return render_template("staff_orders.html", user=user, pending_orders=pending_orders, warehouses=warehouses)


@app.route("/staff/inventory")
@login_required("Staff")
def staff_inventory():
    inv = query(
        """
        SELECT o.order_id AS OrderID, o.warehouse_id AS WarehouseID, o.package_desc AS Product, o.order_date AS Time
        FROM tbl_orders o WHERE o.status='Approved' ORDER BY o.order_date DESC
        """
    )
    return render_template("staff_inventory.html", inventory=inv)


@app.route("/staff/shipments", methods=["GET", "POST"])
@login_required("Staff")
def staff_shipments():
    user = current_user()
    if request.method == "POST":
        shipment_id = int(request.form.get("shipment_id"))
        new_status = request.form.get("status", "Processing")
        execute("UPDATE tbl_shipment SET status=? WHERE shipment_id=?", (new_status, shipment_id))
        if new_status.lower() == "delivered":
            execute(
                "UPDATE tbl_orders SET status='Delivered' WHERE order_id=(SELECT order_id FROM tbl_shipment WHERE shipment_id=?)",
                (shipment_id,),
            )
        execute(
            "INSERT INTO tbl_staff_logs (staff_name, action) VALUES (?, ?)",
            (user["acc_name"], f"Updated Shipment ID {shipment_id} to {new_status}"),
        )
        return redirect(url_for("staff_shipments"))

    shipments = query(
        """
        SELECT s.shipment_id, s.order_id, s.status AS shipment_status, s.mode,
               o.customer_name, o.status AS order_status
        FROM tbl_shipment s JOIN tbl_orders o ON s.order_id=o.order_id
        WHERE s.status != 'Delivered' ORDER BY s.assigned_date DESC
        """
    )
    return render_template("staff_shipments.html", shipments=shipments)


@app.route("/dashboard/admin")
@login_required("Admin")
def admin_dashboard():
    user = current_user()
    return render_template("dashboard_admin.html", user=user)


@app.route("/admin/approvals", methods=["GET", "POST"])
@login_required("Admin")
def admin_approvals():
    if request.method == "POST":
        acc_id = int(request.form.get("acc_id"))
        execute("UPDATE tbl_accounts SET acc_status='Approved' WHERE acc_id=?", (acc_id,))
        return redirect(url_for("admin_approvals"))
    pending = query("SELECT * FROM tbl_accounts WHERE acc_role='Staff' AND LOWER(acc_status)='pending approval'")
    return render_template("admin_approvals.html", pending=pending)

@app.route("/admin/remove_staff", methods=["GET", "POST"])
@login_required("Admin")
def admin_remove_staff():
    
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        if email:
            execute("DELETE FROM tbl_accounts WHERE LOWER(acc_email)=LOWER(?) AND acc_role='Staff'", (email,))
            
    users = query("""
        SELECT acc_id, acc_name, acc_email, acc_role, acc_status
        FROM tbl_accounts
        WHERE acc_role = 'Staff'
        ORDER BY acc_name ASC
    """)
    return render_template("admin_remove_staff.html", users=users)




@app.route("/admin/warehouses", methods=["GET", "POST"])
@login_required("Admin")
def admin_warehouses():
    message = None
    error = None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            name = request.form.get("name", "").strip()
            location = request.form.get("location", "").strip()
            if name and location:
                execute(
                    "INSERT INTO tbl_warehouse (warehouse_name, warehouse_location) VALUES (?, ?)",
                    (name, location),
                )
                message = "Warehouse added."
            else:
                error = "Name and location are required."
        elif action == "deactivate":
            wid = int(request.form.get("warehouse_id"))
            execute("UPDATE tbl_warehouse SET warehouse_status='Inactive' WHERE warehouse_id=?", (wid,))
            message = "Warehouse deactivated."
        elif action == "activate":
            wid = int(request.form.get("warehouse_id"))
            execute("UPDATE tbl_warehouse SET warehouse_status='Active' WHERE warehouse_id=?", (wid,))
            message = "Warehouse activated."
        elif action == "edit":
            wid = int(request.form.get("warehouse_id"))
            name = request.form.get("name", "").strip()
            location = request.form.get("location", "").strip()
            if name and location:
                execute("UPDATE tbl_warehouse SET warehouse_name=?, warehouse_location=? WHERE warehouse_id=?", (name, location, wid))
                message = "Warehouse updated."
            else:
                error = "Name and location are required."
        elif action == "remove":
            wid = int(request.form.get("warehouse_id"))
            # First ensure it's set to Inactive so UI won't show Active after this action
            execute("UPDATE tbl_warehouse SET warehouse_status='Inactive' WHERE warehouse_id=?", (wid,))
            # Safe removal: only delete if no references; otherwise keep Inactive
            ref_orders = query("SELECT COUNT(*) AS c FROM tbl_orders WHERE warehouse_id=?", (wid,))
            ref_ship = query("SELECT COUNT(*) AS c FROM tbl_shipment WHERE warehouse_id=?", (wid,))
            if (ref_orders and ref_orders[0]["c"] == 0) and (ref_ship and ref_ship[0]["c"] == 0):
                execute("DELETE FROM tbl_warehouse WHERE warehouse_id=?", (wid,))
                message = "Warehouse removed."
            else:
                message = "Warehouse has references; kept Inactive. Remove delivered orders to delete."
        return redirect(url_for("admin_warehouses"))
    warehouses = query(
        """
        SELECT w.*,
          (SELECT COUNT(1) FROM tbl_orders o WHERE o.warehouse_id=w.warehouse_id) AS orders_count,
          (SELECT COUNT(1) FROM tbl_shipment s WHERE s.warehouse_id=w.warehouse_id) AS shipments_count
        FROM tbl_warehouse w
        ORDER BY w.warehouse_name ASC
        """
    )
    return render_template("admin_warehouses.html", warehouses=warehouses, message=message, error=error)


@app.route("/admin/inventory", methods=["GET","POST"])
@login_required("Admin")
def admin_inventory():
    message = None
    error = None
    wid = request.args.get("warehouse_id")
    if request.method == "POST":
        try:
            order_id = int(request.form.get("order_id"))
        except Exception:
            order_id = None
        if order_id is None:
            error = "Invalid order."
        else:
            row = query("SELECT status FROM tbl_orders WHERE order_id=?", (order_id,))
            if not row:
                error = "Order not found."
            else:
                status = (row[0]["status"] or "").lower()
                if status == "delivered":
                    execute("DELETE FROM tbl_shipment WHERE order_id=?", (order_id,))
                    execute("DELETE FROM tbl_orders WHERE order_id=?", (order_id,))
                    admin = current_user()
                    if admin:
                        execute("INSERT INTO tbl_staff_logs (staff_name, action) VALUES (?, ?)", (admin["acc_name"], f"Removed delivered order #{order_id}"))
                    message = "Delivered order removed."
                else:
                    error = "Only Delivered orders can be removed."
        # keep current filter on redirect
        return redirect(url_for("admin_inventory", warehouse_id=wid))

    params = []
    where = "WHERE o.status IN ('Approved','Delivered')"
    if wid and wid.isdigit():
        where += " AND o.warehouse_id=?"
        params.append(int(wid))
    inv = query(
        f"""
        SELECT o.order_id AS OrderID,
               o.tracking_number AS Tracking,
               o.warehouse_id AS WarehouseID,
               w.warehouse_name AS Warehouse,
               o.package_desc AS Product,
               o.order_date AS Time,
               o.status AS Status
        FROM tbl_orders o
        LEFT JOIN tbl_warehouse w ON w.warehouse_id=o.warehouse_id
        {where}
        ORDER BY o.order_date DESC
        """,
        tuple(params),
    )
    warehouses = query("SELECT warehouse_id, warehouse_name FROM tbl_warehouse ORDER BY warehouse_name ASC")
    return render_template(
        "admin_inventory.html",
        inventory=inv,
        warehouses=warehouses,
        selected_wid=(int(wid) if wid and wid.isdigit() else None),
        message=message,
        error=error,
    )


@app.route("/admin/shipments")
@login_required("Admin")
def admin_shipments():
    shipments = query(
        """
        SELECT s.shipment_id, s.order_id, s.status, s.mode, w.warehouse_name
        FROM tbl_shipment s LEFT JOIN tbl_warehouse w ON s.warehouse_id=w.warehouse_id
        ORDER BY s.assigned_date DESC
        """
    )
    return render_template("admin_shipments.html", shipments=shipments)


@app.route("/admin/staff_logs")
@login_required("Admin")
def admin_staff_logs():
    logs = query("SELECT staff_name, action, log_date FROM tbl_staff_logs ORDER BY log_date DESC")
    return render_template("admin_staff_logs.html", logs=logs)


@app.route("/dashboard/superadmin")
@login_required("Super Admin")
def superadmin_dashboard():
    user = current_user()
    return render_template("dashboard_superadmin.html", user=user)


@app.route("/superadmin/approvals", methods=["GET", "POST"])
@login_required("Super Admin")
def superadmin_approvals():
    if request.method == "POST":
        acc_id = int(request.form.get("acc_id"))
        action = (request.form.get("action") or "approve").lower()
        if action == "reject":
            execute("UPDATE tbl_accounts SET acc_status='Rejected' WHERE acc_id=?", (acc_id,))
        else:
            execute("UPDATE tbl_accounts SET acc_status='Approved' WHERE acc_id=?", (acc_id,))
        return redirect(url_for("superadmin_approvals"))
    pending = query("SELECT * FROM tbl_accounts WHERE acc_role='Admin' AND LOWER(acc_status)='pending approval'")
    return render_template("superadmin_approvals.html", pending=pending)


@app.route("/superadmin/add", methods=["GET","POST"])
@login_required("Super Admin")
def superadmin_add():
    if request.method == "POST":
        name = request.form.get("name"," ").strip()
        email = request.form.get("email"," ").strip()
        password = request.form.get("password"," ")
        contact = request.form.get("contact"," ").strip()
        if not name or not email or not password:
            return render_template("superadmin_add_sa.html", error="All required fields must be filled.")
        exists = query("SELECT 1 FROM tbl_accounts WHERE acc_email=?", (email,))
        if exists:
            return render_template("superadmin_add_sa.html", error="Email already exists.")
        execute(
            "INSERT INTO tbl_accounts (acc_name, acc_email, acc_pass, acc_contact, acc_role, acc_status) VALUES (?,?,?,?,?,?)",
            (name, email, password, contact, "Super Admin", "Approved"),
        )
        return render_template("superadmin_add_sa.html", message="New Super Admin added successfully.")
    return render_template("superadmin_add_sa.html")


@app.route("/superadmin/manage", methods=["GET","POST"])
@login_required("Super Admin")
def superadmin_manage():
    message = None
    error = None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            name = request.form.get("name"," ").strip()
            email = request.form.get("email"," ").strip()
            password = request.form.get("password"," ")
            contact = request.form.get("contact"," ")
            role = request.form.get("role","Staff")
            if role not in ("Staff","Admin"):
                role = "Staff"
            if not name or not email or not password:
                error = "All required fields must be filled."
            elif query("SELECT 1 FROM tbl_accounts WHERE acc_email=?", (email,)):
                error = "Email already exists."
            else:
                execute(
                    "INSERT INTO tbl_accounts (acc_name, acc_email, acc_pass, acc_contact, acc_role, acc_status) VALUES (?,?,?,?,?,?)",
                    (name, email, password, contact, role, "Approved"),
                )
                message = f"{role} account added successfully."
        elif action == "remove":
            email = request.form.get("email"," ").strip()
            if not email:
                error = "Email is required."
            else:
                execute("DELETE FROM tbl_accounts WHERE acc_email=? AND acc_role IN ('Staff','Admin')", (email,))
                message = "Account removed if existed."
    accounts = query("SELECT acc_id, acc_name, acc_email, acc_role, acc_status FROM tbl_accounts ORDER BY acc_id ASC")
    return render_template("superadmin_manage_accounts.html", accounts=accounts, message=message, error=error)


@app.route("/superadmin/logs")
@login_required("Super Admin")
def superadmin_logs():
    logs = query("SELECT log_id, staff_name, action, log_date FROM tbl_staff_logs ORDER BY log_date DESC")
    return render_template("superadmin_logs.html", logs=logs)


@app.route("/superadmin/track")
@login_required("Super Admin")
def superadmin_track():
    view = request.args.get("view","orders")
    rows = []
    if view == "inventory":
        rows = query(
            "SELECT o.order_id AS OrderID, o.warehouse_id AS WarehouseID, o.package_desc AS Product, o.order_date AS Time FROM tbl_orders o WHERE o.status='Approved' ORDER BY o.order_date DESC"
        )
    elif view == "shipments":
        rows = query(
            "SELECT s.shipment_id, s.mode AS Courier, s.status AS Status, w.warehouse_name AS Location FROM tbl_shipment s JOIN tbl_warehouse w ON s.warehouse_id=w.warehouse_id ORDER BY s.assigned_date DESC"
        )
    else:
        rows = query(
            "SELECT order_id, customer_name, status, order_date FROM tbl_orders ORDER BY order_date DESC"
        )
    return render_template("superadmin_track.html", view=view, rows=rows)


if __name__ == "__main__":
    with app.app_context():
        init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)