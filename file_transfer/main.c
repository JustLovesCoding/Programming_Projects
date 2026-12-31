#include <stdio.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <endian.h>
#include <arpa/inet.h>
#include <signal.h>
#include <errno.h>
#include <unistd.h>

#define MAGIC_NUMBER 0x54524E53  // "TRNS" in ASCII
#define CHUNK_SIZE 65536
#define MAX_FILENAME 255

typedef struct __attribute__((packed)) {
    uint32_t magic;       // Identify valid protocol traffic
    uint64_t file_size;   // Supports files > 4 GB
    uint16_t name_len;    // Length of the filename that follows
} FileHeader;

int send_all(int sockfd, const void *buf, size_t len)
{
    const char *p = (const char *)buf;
    size_t total = 0;

    while (total < len)
    {
        ssize_t n = send(sockfd, p + total, len - total, 0);
        if (n == -1)
        {
            if (errno == EINTR)
                continue; // Interrupted by signal, retry
            return -1;
        }
        if (n == 0)
            return -1; // Connection closed

        total += (size_t)n;
    }
    return 0;
}

int recv_all(int sockfd, void *buf, size_t len)
{
    char *p = (char *)buf;
    size_t total = 0;

    while (total < len)
    {
        ssize_t n = recv(sockfd, p + total, len - total, 0);
        if (n == -1)
        {
            if (errno == EINTR)
                continue; // Interrupted by signal, retry
            return -1;
        }
        if (n == 0)
            return -1; // Peer disconnected

        total += (size_t)n;
    }
    return 0;
}

int send_file(int sockfd, const char *filepath, const char *filename, const FileHeader *header)
{	
	
	FILE *fp = fopen(filepath, "rb");

	if (!fp)
	{
		perror("Failed to open the file");
		return -1;
	}

	if (send_all(sockfd, header, sizeof(*header)) < 0 ||
    	    send_all(sockfd, filename, strlen(filename)) < 0)
	{
    		fclose(fp);
    		return -1;
	}


	
	unsigned char buffer[CHUNK_SIZE];
	size_t bytes_read;

	// reading up to the CHUNK_SIZE at the time
	while((bytes_read = fread(buffer, 1, sizeof(buffer), fp)) > 0)
	{
		// sending exactly the number of bytes read
		if(send_all(sockfd, buffer, bytes_read) < 0)
		{
			fclose(fp);
			return -1;	
		}
	}
	
	// checking if fread stoped because of read disk erroe rather than EOF
	if (ferror(fp))
	{
		perror("fread");
		fclose(fp);
		return -1;
	}
	
	fclose(fp);

	return 0;
}

int recv_file(int sockfd, const char *save_dir)
{
	FileHeader header;
	
	if (recv_all(sockfd, &header, sizeof(header)) < 0)
	{
		fprintf(stderr, "Failed to receive the Header\n");
		return -1;
	}

	header.magic = ntohl(header.magic);
	header.file_size = be64toh(header.file_size);
	header.name_len = ntohs(header.name_len);

	if (header.magic != MAGIC_NUMBER)
	{
		fprintf(stderr, "Invalid magic nember\n");
		return -1;	
	}
	
	if (header.name_len == 0 || header.name_len > MAX_FILENAME)
	{
		fprintf(stderr, "Invalid Filename lenght\n");
		return -1;
	}

	// receiving filename and null terminating it
	char raw_name[MAX_FILENAME + 1];
	if (recv_all(sockfd, raw_name, header.name_len) < 0)
	{
		fprintf(stderr, "Failed to recieve file name\n");
		return -1;
	}
	raw_name[header.name_len] = '\0';

	// stripping any directory component to prevent path traversal
   	const char *base_name = strrchr(raw_name, '/');
    	base_name = base_name ? base_name + 1 : raw_name;
    	if (base_name[0] == '\0' || strcmp(base_name, ".") == 0 || strcmp(base_name, "..") == 0) 
	{
        	fprintf(stderr, "Unsafe filename received\n");
        	return -1;
   	}
	
	// Building destination path safely
   	 const char *dir = (save_dir != NULL) ? save_dir : ".";
   	 char dest_path[4096];
   	 int written = snprintf(dest_path, sizeof(dest_path), "%s/%s", dir, base_name);
    	if (written < 0 || (size_t)written >= sizeof(dest_path))
   	 {
        	fprintf(stderr, "Destination path too long\n");
        	return -1;
   	 }

    	FILE *fp = fopen(dest_path, "wb");
   	 if (!fp)
    	{
        	perror("Failed to create output file");
        	return -1;
   	}

   	 // receive file contents in chunks
   	 unsigned char buffer[CHUNK_SIZE];
    	uint64_t remaining = header.file_size;

    	while (remaining > 0)
    	{
        	size_t to_read = (remaining < CHUNK_SIZE) ? (size_t)remaining : CHUNK_SIZE;
        	if (recv_all(sockfd, buffer, to_read) < 0)
       		 {
            		fprintf(stderr, "Connection lost during file transfer\n");
           		fclose(fp);
           		return -1;
        	 }

        if (fwrite(buffer, 1, to_read, fp) != to_read)
        {
            perror("fwrite");
            fclose(fp);
            return -1;
        }
        remaining -= to_read;

   	}

    fclose(fp);
    printf("Received %s (%llu bytes)\n", dest_path, (unsigned long long)header.file_size);

    return 0;

}

int main(int argc, char *argv[])
{
	signal(SIGPIPE, SIG_IGN);

	char *mode1 = "-s";
	char *mode2 = "-r";
	char *ptr;
	long port = 0;
	struct stat file_info;
	const char *filepath = NULL;
	const char *filename = NULL;

	if (argc < 2)
	{
    		fprintf(stderr, "Usage: %s -s <port> <targetIp> <file> | -r <port> [save_dir]\n", argv[0]);
    		return EXIT_FAILURE;
	}

	if ( strcmp(argv[1], mode1) == 0 )
	{
		if (argc != 5)
		{
			fprintf(stderr, "Usage: %s -s <port> <targetIp> <local_file_path>\n", argv[0]);
			return EXIT_FAILURE;
		}

		// converting port number to long int
		port = strtol(argv[2], &ptr, 10);
		if (*ptr != '\0' ||  port < 1024 || port > 65535)
		{
			fprintf(stderr, "Port Number %ld not in the range 1024-65535\n", port);
			return EXIT_FAILURE;
		}
		

		//confirming the file exist
		if ( stat(argv[4], &file_info) == -1)
		{
			perror("Error");
			return EXIT_FAILURE;
		}
		// checking if the file is a regular file
		if (!S_ISREG(file_info.st_mode))
		{
			fprintf(stderr, "<%s> must be a regular file\n", argv[4]);
			return EXIT_FAILURE;
		
		}

		filepath = argv[4];
		filename = strrchr(filepath, '/');
		filename = (filename != NULL) ? filename + 1 : filepath;

		// converting each multi bytes filed to Big-Indian
		FileHeader header;
		header.magic = htonl(MAGIC_NUMBER); // unit32_t converted to host to network long
		header.file_size = htobe64((uint64_t)file_info.st_size);

		size_t name_len = strlen(filename);
		if (name_len == 0 || name_len > UINT16_MAX)
		{
    			fprintf(stderr, "Invalid filename length\n");
    			return EXIT_FAILURE;
		}
		header.name_len = htons((uint16_t)name_len); // unit16_t converted host to network short

		// client socket logic for the sender

		int sockfd = socket(AF_INET, SOCK_STREAM, 0);
		if (sockfd == -1)
		{
			perror("socket");
			return EXIT_FAILURE;	
		}

		struct sockaddr_in server_addr = {0};
		server_addr.sin_family = AF_INET;
		server_addr.sin_port = htons((uint16_t)port);
		
		if (inet_pton(AF_INET, argv[3], &server_addr.sin_addr) <= 0)
		{
			fprintf(stderr, "Invalid IPv4 address: %s\n", argv[3]);
			close(sockfd);
			return EXIT_FAILURE;
		}

		if (connect(sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) == -1)
		{
			perror("connect");
			close(sockfd);
			return EXIT_FAILURE;
		}

		printf("Connected to %s:%ld. Sending %s...\n", argv[3], port, filename);
		int res = send_file(sockfd, filepath, filename, &header);
		close(sockfd);

		if (res < 0)
		{
    			fprintf(stderr, "File transfer failed.\n");
    			return EXIT_FAILURE;
		}
		printf("File sent successfully.\n");
	}	

	else if ( strcmp(argv[1], mode2) == 0 ) 
	{
		if (argc != 3 && argc != 4)
		{
			fprintf(stderr, "Usage: %s -r <port> [save_directory(optional)]\n", argv[0]);
			return EXIT_FAILURE;
		}

		port = strtol(argv[2], &ptr, 10);
		if (*ptr != '\0' || port < 1024 || port > 65535)
		{
			fprintf(stderr, "Port Number %ld not in the range 1024-65535\n", port);
			return EXIT_FAILURE;
		}
		
		// building socket server logic for the receiver
		const char *save_dir = (argc == 4) ? argv[3] : NULL;

		int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
		if (listen_fd == -1)
		{
			perror("listen socket");
			close(listen_fd);
			return EXIT_FAILURE;
		}

		// fix for port in use
		int opt = 1;
		setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

		struct sockaddr_in addr = {0};
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = INADDR_ANY;
		addr.sin_port = htons((uint16_t)port);

		if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == -1)
		{
			perror("bind");
			close(listen_fd);
			return EXIT_FAILURE;
		}

		if (listen(listen_fd, 5) == -1)
		{
			perror("listen");
			close(listen_fd);
			return EXIT_FAILURE;
		}

		printf("Listening on port %ld...\n", port);

		struct sockaddr_in client_addr;
		socklen_t client_len = sizeof(client_addr);
		int client_fd = accept(listen_fd,(struct sockaddr *)&client_addr, &client_len);

		if (client_fd == -1)
		{
			perror("accept");
			close(listen_fd);
			return EXIT_FAILURE;
		}
		
		int res = recv_file(client_fd, save_dir);
		close(client_fd);
		close(listen_fd);

		return (res < 0) ? EXIT_FAILURE : EXIT_SUCCESS;

	}
	else
	{
		fprintf(stderr, "Unknown mode %s\nUsage: %s -s or -r\n",argv[1], argv[0]);
		return EXIT_FAILURE;
	}


	return 0;
}
