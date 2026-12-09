import { Link, useLocation } from "react-router-dom";

export default function Layout({ children }) {
  const { pathname } = useLocation();

  return (
    <div className="app-shell">
      <header className="site-header">
        <div className="header-inner">
          <Link to="/" className="brand">
            Repo Doctor
          </Link>
          <nav className="nav-links" aria-label="Main navigation">
            <Link to="/" className={pathname === "/" ? "nav-link active" : "nav-link"}>
              Home
            </Link>
            <Link
              to="/history"
              className={pathname === "/history" ? "nav-link active" : "nav-link"}
            >
              History
            </Link>
          </nav>
        </div>
      </header>

      <main className="main-content">{children}</main>

      <footer className="site-footer">
        <p>
          Repo Doctor scans the default branch of public GitHub repos. Not a substitute
          for a security review.
        </p>
      </footer>
    </div>
  );
}
