from .server import create_server


def main():
    server = create_server()
    print(f"ZTNA MVP listening on http://{server.server_address[0]}:{server.server_address[1]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ZTNA MVP")
    finally:
        server.server_close()
        server.service.close()


if __name__ == "__main__":
    main()
